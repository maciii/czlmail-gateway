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
}
fn addr_scope(scope:&str,want:&str)->bool{
    scope.split_ascii_whitespace().any(|s|s==want||s.strip_prefix("https://outlook.office.com/")==Some(want)
        ||s.strip_prefix("https://outlook.office365.com/")==Some(want))
}
fn secret(s:&str)->bool{!s.is_empty()&&s.len()<=16_384&&s.bytes().all(|b|(0x21..=0x7e).contains(&b))}
impl Access{
    pub(super) fn owned(db:Connection,ring:Arc<LegacyKeyring>,owner:&str,account:&str,provider:Provider)->Result<Self,Error>{
        db.pragma_update(None,"synchronous","FULL").map_err(|_|Error::Protocol)?;
        let value=Self{db,ring,owner:owner.into(),account:account.into(),provider};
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
        let (status,response)=oauth_https::post(authority,&token_path,&body)?;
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
