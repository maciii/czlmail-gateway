//! Existing Go OAuth grant and app secret, isolated to the authenticated
//! owned account. Refresh never broadens scopes or takes redirect/host input.
use super::{ProviderError as Error,oauth_https};
use crate::{go_keyring::{LegacyKeyring,Purpose},legacy_rotation::AssociatedData};
use chrono::{DateTime,Duration,SecondsFormat,Utc};
use rusqlite::{Connection,OptionalExtension,params};
use serde::{Deserialize,Serialize};
use serde_json::Value;
use std::sync::Arc;
use zeroize::{Zeroize,Zeroizing};

#[derive(Deserialize,Serialize)]
#[serde(rename_all="camelCase")]
struct Grant{
    access_token:String,
    refresh_token:String,
    expiry:String,
    #[serde(default,skip_serializing_if="String::is_empty")]
    scope:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    account:Option<Value>,
}
impl Drop for Grant{
    fn drop(&mut self){self.access_token.zeroize();self.refresh_token.zeroize();}
}
#[derive(Deserialize)]
struct Reply{
    #[serde(default)] access_token:String,
    #[serde(default)] refresh_token:String,
    #[serde(default)] scope:String,
    #[serde(default)] token_type:String,
    #[serde(default)] expires_in:i64,
    #[serde(default)] error:String,
}
impl Drop for Reply{
    fn drop(&mut self){self.access_token.zeroize();self.refresh_token.zeroize();}
}
#[derive(Clone,Copy,Eq,PartialEq)]
pub(super) enum Provider{Microsoft,Google}
impl Provider{
    fn kind(self)->&'static str{match self{Self::Microsoft=>"microsoft",Self::Google=>"gmail"}}
    fn name(self)->&'static str{match self{Self::Microsoft=>"microsoft",Self::Google=>"google"}}
    fn allows_imap(self,granted:&str)->bool{
        match self{
            Self::Microsoft=>addr_scope(granted,"IMAP.AccessAsUser.All"),
            Self::Google=>granted.split_ascii_whitespace().any(|s|s=="https://mail.google.com/"),
        }
    }
}
pub(super) struct Access{
    db:Connection,ring:Arc<LegacyKeyring>,owner:String,account:String,provider:Provider,
    proxy:Option<Arc<super::legacy_proxy::Proxy>>,
}
fn addr_scope(scope:&str,want:&str)->bool{
    scope.split_ascii_whitespace().any(|s|s==want||s.strip_prefix("https://outlook.office.com/")==Some(want)
        ||s.strip_prefix("https://outlook.office365.com/")==Some(want))
}
fn secret(s:&str)->bool{!s.is_empty()&&s.len()<=16_384&&s.bytes().all(|b|(0x21..=0x7e).contains(&b))}
impl Access{
    pub(super) fn owned(db:Connection,ring:Arc<LegacyKeyring>,owner:&str,account:&str,provider:Provider,proxy:Option<Arc<super::legacy_proxy::Proxy>>)->Result<Self,Error>{
        db.pragma_update(None,"synchronous","FULL").map_err(|_|Error::Protocol)?;
        let value=Self{db,ring,owner:owner.into(),account:account.into(),provider,proxy};
        // Verify the encrypted old grant without refreshing or retaining a
        // decrypted copy across a native launcher failure.
        value.load()?;
        Ok(value)
    }
    fn aad(&self)->AssociatedData<'_>{AssociatedData{table:"upstreams",row:&self.account,column:"oauth_token_sealed"}}
    fn load(&self)->Result<(String,Grant),Error>{
        let cipher:String=self.db.query_row("SELECT coalesce(a.oauth_token_sealed,'') FROM upstreams a JOIN users u ON a.user_id=u.id
            WHERE a.public_id=? AND u.public_id=? AND a.kind=? AND a.paused=0 AND u.disabled=0",
            params![self.account,self.owner,self.provider.kind()],|r|r.get(0)).optional().map_err(|_|Error::Protocol)?.ok_or(Error::Account)?;
        let plain=self.ring.open(Purpose::UpstreamSecret,&self.aad(),&cipher).map_err(|_|Error::Authentication)?;
        if plain.len()>128*1024{return Err(Error::Authentication);}
        let belief:Grant=serde_json::from_slice(&plain).map_err(|_|Error::Authentication)?;
        if !secret(&belief.refresh_token)||!belief.access_token.is_empty()&&!secret(&belief.access_token)
            ||!belief.scope.is_empty()&&!self.provider.allows_imap(&belief.scope){
            return Err(Error::Authentication);
        }
        Ok((cipher,belief))
    }
    pub(super) fn token(&self,now:DateTime<Utc>,replace:bool,smtp:bool)->Result<Zeroizing<String>,Error>{
        let (prior,mut old)=self.load()?;
        if self.provider==Provider::Microsoft&&smtp&&!old.scope.is_empty()&&!addr_scope(&old.scope,"SMTP.Send"){return Err(Error::Authentication);}
        let freshness=now.checked_add_signed(Duration::minutes(5)).ok_or(Error::Protocol)?;
        if !replace&&!old.access_token.is_empty()&&DateTime::parse_from_rfc3339(&old.expiry)
            .is_ok_and(|at|at.with_timezone(&Utc)>freshness){
            return Ok(Zeroizing::new(std::mem::take(&mut old.access_token)));
        }
        let (client,secret_box,stored_tenant):(String,String,String)=self.db.query_row(
            "SELECT client_id,coalesce(client_secret_sealed,''),coalesce(tenant,'') FROM oauth_apps WHERE provider=?",
            [self.provider.name()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|Error::Protocol)?.ok_or(Error::Authentication)?;
        let tenant=if stored_tenant.is_empty(){"common"}else{stored_tenant.as_str()};
        if !secret(&client)||client.len()>256||tenant.len()>128||!tenant.bytes().all(|b|b.is_ascii_alphanumeric()||b".-".contains(&b)){
            return Err(Error::Authentication);
        }
        let app=self.ring.open(Purpose::OAuthClient,
            &AssociatedData{table:"oauth_apps",row:self.provider.name(),column:"client_secret_sealed"},&secret_box)
            .map_err(|_|Error::Authentication)?;
        if app.is_empty()||app.len()>1024||app.contains(&0){return Err(Error::Authentication);}
        let (authority,token_path)=match self.provider{
            Provider::Microsoft=>("login.microsoftonline.com",format!("/{tenant}/oauth2/v2.0/token")),
            Provider::Google=>("oauth2.googleapis.com","/token".into()),
        };
        let items=vec![("grant_type",&b"refresh_token"[..]),("client_id",client.as_bytes()),
            ("client_secret",app.as_slice()),("refresh_token",old.refresh_token.as_bytes())];
        let body=oauth_https::form(&items);
        let (status,response)=oauth_https::post_with_owned_proxy(authority,&token_path,&body,self.proxy.clone())?;
        let mut got:Reply=serde_json::from_slice(&response).map_err(|_|Error::Transport)?;
        if !(200..300).contains(&status){
            return Err(if matches!(got.error.as_str(),"invalid_grant"|"invalid_client"|"invalid_scope"|"unauthorized_client"){
                Error::Authentication
            }else{Error::Transport});
        }
        if !got.token_type.eq_ignore_ascii_case("bearer")||!secret(&got.access_token)||
            !got.refresh_token.is_empty()&&!secret(&got.refresh_token)||!(1..=2_678_400).contains(&got.expires_in){
            return Err(Error::Protocol);
        }
        if !got.scope.is_empty(){
            if !self.provider.allows_imap(&got.scope)||self.provider==Provider::Microsoft&&smtp&&!addr_scope(&got.scope,"SMTP.Send"){
                return Err(Error::Authentication);
            }
            old.scope=std::mem::take(&mut got.scope);
        }
        old.access_token.zeroize();
        old.access_token=std::mem::take(&mut got.access_token);
        if !got.refresh_token.is_empty(){
            old.refresh_token.zeroize();
            old.refresh_token=std::mem::take(&mut got.refresh_token);
        }
        let expiry=now.checked_add_signed(Duration::seconds(got.expires_in)).ok_or(Error::Protocol)?;
        old.expiry=expiry.to_rfc3339_opts(SecondsFormat::Nanos,true);
        let plaintext=Zeroizing::new(serde_json::to_vec(&old).map_err(|_|Error::Protocol)?);
        let sealed=self.ring.seal(Purpose::UpstreamSecret,&self.aad(),&plaintext).map_err(|_|Error::Key)?;
        if self.db.execute("UPDATE upstreams SET oauth_token_sealed=?,updated_at=? WHERE public_id=? AND kind=?
            AND paused=0 AND oauth_token_sealed=? AND user_id=(SELECT id FROM users WHERE public_id=? AND disabled=0)
            AND EXISTS(SELECT 1 FROM oauth_apps WHERE provider=? AND client_id=? AND coalesce(client_secret_sealed,'')=? AND coalesce(tenant,'')=?)",
            params![sealed,now.format("%Y-%m-%d %H:%M:%S%.f+00:00").to_string(),self.account,self.provider.kind(),prior,self.owner,self.provider.name(),client,secret_box,stored_tenant]).map_err(|_|Error::Protocol)?!=1{
            return Err(Error::Authentication);
        }
        Ok(Zeroizing::new(std::mem::take(&mut old.access_token)))
    }
}
pub(super) fn xoauth(user:&str,token:&str)->Result<Zeroizing<Vec<u8>>,Error>{
    if user.is_empty()||user.len()>254||user.chars().any(char::is_control)||!secret(token){return Err(Error::Authentication);}
    let mut frame=Zeroizing::new(b"user=".to_vec());
    frame.extend_from_slice(user.as_bytes());
    frame.extend_from_slice(b"\x01auth=Bearer ");
    frame.extend_from_slice(token.as_bytes());
    frame.extend_from_slice(b"\x01\x01");
    Ok(frame)
}

#[derive(Deserialize)]
struct CodeReply{
    access_token:String,refresh_token:String,expires_in:i64,token_type:String,
    #[serde(default)] scope:String,
    #[serde(default)] id_token:String,
}
impl Drop for CodeReply{
    fn drop(&mut self){self.access_token.zeroize();self.refresh_token.zeroize();self.id_token.zeroize();}
}
#[derive(Deserialize)]
struct Claims{
    aud:String,iss:String,tid:String,exp:i64,
    #[serde(default)] email:String,
    #[serde(default)] preferred_username:String,
    #[serde(default)] oid:String,
}
fn outlook_claims(jwt:&str,client:&str,tenant:&str,now:DateTime<Utc>)->Result<Claims,Error>{
    use base64::{Engine,engine::general_purpose::URL_SAFE_NO_PAD};
    // This token is obtained directly from the pinned HTTPS token endpoint
    // with one-use code and PKCE; no token supplied by the browser is trusted.
    // The audience, issuer, tenant and time claims still must match discovery.
    if jwt.len()>32_768{return Err(Error::Authentication);}
    let mut fields=jwt.split('.');
    let typ=fields.next().filter(|s|!s.is_empty()).ok_or(Error::Authentication)?;
    let payload=fields.next().ok_or(Error::Authentication)?;
    let signed=fields.next().filter(|s|!s.is_empty()).ok_or(Error::Authentication)?;
    if fields.next().is_some()||!typ.bytes().chain(signed.bytes()).all(|b|b.is_ascii_alphanumeric()||b"-_".contains(&b)){
        return Err(Error::Authentication);
    }
    let plain=Zeroizing::new(URL_SAFE_NO_PAD.decode(payload).map_err(|_|Error::Authentication)?);
    let parsed:Claims=serde_json::from_slice(&plain).map_err(|_|Error::Authentication)?;
    let is_guid=|v:&str|v.len()==36&&v.bytes().all(|b|b.is_ascii_hexdigit()||b==b'-');
    if parsed.aud!=client||!is_guid(&parsed.tid)||parsed.iss!=format!("https://login.microsoftonline.com/{}/v2.0",parsed.tid)
        ||parsed.exp<=now.timestamp()||parsed.exp>now.timestamp().saturating_add(86_400)
        ||(is_guid(tenant)&&!tenant.eq_ignore_ascii_case(&parsed.tid)){
        return Err(Error::Authentication);
    }
    Ok(parsed)
}
pub(crate) struct NewGrant{
    pub encoded:Zeroizing<Vec<u8>>,pub login:String,pub personal:bool,pub address_confirmed:bool,
}
fn consumer_login(value:&str)->bool{
    let Some((_,domain))=value.split_once('@')else{return false;};
    let domain=domain.to_ascii_lowercase();
    if matches!(domain.as_str(),"msn.com"|"windowslive.com"|"passport.com"){return true;}
    for stem in ["outlook.","hotmail.","live."]{
        if let Some(rest)=domain.strip_prefix(stem){
            let labels=rest.split('.').collect::<Vec<_>>();
            if labels.len()<=2&&labels.iter().all(|v|!v.is_empty()&&v.len()<=3){return true;}
        }
    }
    false
}
pub(crate) fn exchange_reauth(
    provider:&str,client:&str,secret_bytes:&[u8],tenant:&str,redirect:&str,code:&str,verifier:&str,
    expected_login:&str,now:DateTime<Utc>,
)->Result<NewGrant,Error>{
    let microsoft=provider=="microsoft";
    if !microsoft&&provider!="google"||!secret(client)||!secret(code)||!secret(verifier)||!(43..=128).contains(&verifier.len())
        ||secret_bytes.is_empty()||secret_bytes.len()>1024||!redirect.starts_with("https://")&&
            !redirect.starts_with("http://127.0.0.1:")&&!redirect.starts_with("http://localhost:"){
        return Err(Error::Authentication);
    }
    let tenant=if tenant.is_empty(){"common"}else{tenant};
    let (host,path)=if microsoft{
        if tenant.len()>64||!tenant.bytes().all(|b|b.is_ascii_alphanumeric()||b".-".contains(&b)){return Err(Error::Address);}
        ("login.microsoftonline.com",format!("/{tenant}/oauth2/v2.0/token"))
    }else{("oauth2.googleapis.com","/token".into())};
    let form=oauth_https::form(&[("grant_type",b"authorization_code"),("client_id",client.as_bytes()),
        ("client_secret",secret_bytes),("redirect_uri",redirect.as_bytes()),("code",code.as_bytes()),
        ("code_verifier",verifier.as_bytes())]);
    let (status,plain)=oauth_https::post(host,&path,&form)?;
    if !(200..300).contains(&status){return Err(Error::Authentication);}
    let mut tokens:CodeReply=serde_json::from_slice(&plain).map_err(|_|Error::Protocol)?;
    if !secret(&tokens.access_token)||!secret(&tokens.refresh_token)||!tokens.token_type.eq_ignore_ascii_case("bearer")
        ||!(1..=2_678_400).contains(&tokens.expires_in){return Err(Error::Authentication);}
    if !tokens.scope.is_empty(){
        let valid=if microsoft{Provider::Microsoft.allows_imap(&tokens.scope)&&addr_scope(&tokens.scope,"SMTP.Send")}
            else{Provider::Google.allows_imap(&tokens.scope)};
        if !valid{return Err(Error::Authentication);}
    }
    let (actual,diagnostic,personal)=if microsoft{
        let identity=outlook_claims(&tokens.id_token,client,tenant,now)?;
        let actual=if identity.email.is_empty(){identity.preferred_username.clone()}else{identity.email.clone()};
        let personal=identity.tid=="9188040d-6c67-4c5b-b112-36a304b66dad";
        (actual,Some(serde_json::json!({"email":identity.email,"preferredUsername":identity.preferred_username,
            "tid":identity.tid,"oid":identity.oid})),personal)
    }else{(oauth_https::gmail_profile_email(&tokens.access_token)?,None,false)};
    if actual.is_empty()||!expected_login.is_empty()&&!actual.eq_ignore_ascii_case(expected_login){return Err(Error::Account);}
    let expiry=now.checked_add_signed(Duration::seconds(tokens.expires_in)).ok_or(Error::Protocol)?;
    let grant=Grant{access_token:std::mem::take(&mut tokens.access_token),refresh_token:std::mem::take(&mut tokens.refresh_token),
        expiry:expiry.to_rfc3339_opts(SecondsFormat::Nanos,true),scope:std::mem::take(&mut tokens.scope),account:diagnostic};
    let encoded=Zeroizing::new(serde_json::to_vec(&grant).map_err(|_|Error::Protocol)?);
    let address_confirmed=!personal||consumer_login(&actual);
    Ok(NewGrant{encoded,login:actual,personal,address_confirmed})
}
