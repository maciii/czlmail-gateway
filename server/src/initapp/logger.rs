//! JSON log lines like Go's slog JSON handler: `time`, `level`, `msg`, then the fields of
//! the enclosing spans (such as `trace_id`) and of the event.

use std::fmt::Write as _;
use std::io::Write as _;

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber, span};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry, filter::LevelFilter};

/// Sets the log level: debug, info (default), warn or error. Debug adds IMAP watch
/// events and per-folder sync counts, never message content.
pub const ENV_LOG_LEVEL: &str = "GATEWAY_LOG_LEVEL";

/// Installs the JSON logger used everywhere, at the level `GATEWAY_LOG_LEVEL` names.
pub fn init() {
    let level = std::env::var(ENV_LOG_LEVEL)
        .ok()
        .and_then(|v| parse_level(&v))
        .unwrap_or(LevelFilter::INFO);
    // A second call (tests) keeps the first logger.
    let _ = Registry::default()
        .with(JsonLayer { captured: false }.with_filter(level))
        .try_init();
}

/// Installs the same logger at debug for the gateway's own events, written through
/// the test harness's captured output: a test's logs show only when it fails.
#[cfg(feature = "test-support")]
pub fn init_test() {
    let ours = tracing_subscriber::filter::filter_fn(|m| {
        m.target().starts_with("czlmail_gateway") && *m.level() <= Level::DEBUG
    });
    let _ = Registry::default()
        .with(JsonLayer { captured: true }.with_filter(ours))
        .try_init();
}

/// Reads a slog level name ("debug", "INFO", "warn+2"); `None` if it is not one.
fn parse_level(v: &str) -> Option<LevelFilter> {
    let v = v.trim();
    let (name, offset) = match v.find(['+', '-']) {
        Some(i) => (&v[..i], v[i..].parse::<i32>().ok()?),
        None => (v, 0),
    };
    let base = match name.to_ascii_lowercase().as_str() {
        "debug" => -4,
        "info" => 0,
        "warn" => 4,
        "error" => 8,
        _ => return None,
    };
    // slog logs events at or above the level: debug -4, info 0, warn 4, error 8.
    Some(match base + offset {
        ..=-4 => LevelFilter::DEBUG,
        -3..=0 => LevelFilter::INFO,
        1..=4 => LevelFilter::WARN,
        5..=8 => LevelFilter::ERROR,
        _ => LevelFilter::OFF,
    })
}

struct JsonLayer {
    /// Writes with `print!`, which the test harness captures per test.
    captured: bool,
}

/// Fields recorded on a span, kept in its extensions.
struct SpanFields(Map<String, Value>);

struct Visitor<'a>(&'a mut Map<String, Value>);

impl Visitor<'_> {
    fn put(&mut self, field: &Field, v: Value) {
        let name = match field.name() {
            "message" => "msg",
            n => n,
        };
        self.0.insert(name.to_owned(), v);
    }
}

impl Visit for Visitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.put(field, Value::String(format!("{value:?}")));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, Value::String(value.to_owned()));
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, value.into());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, value.into());
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(field, value.into());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, value.into());
    }
    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.put(field, Value::String(value.to_string()));
    }
}

impl<S> Layer<S> for JsonLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        let mut fields = Map::new();
        attrs.record(&mut Visitor(&mut fields));
        span.extensions_mut().insert(SpanFields(fields));
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        let mut ext = span.extensions_mut();
        if let Some(SpanFields(fields)) = ext.get_mut::<SpanFields>() {
            values.record(&mut Visitor(fields));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut fields = Map::new();
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                if let Some(SpanFields(f)) = span.extensions().get::<SpanFields>() {
                    fields.extend(f.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
            }
        }
        event.record(&mut Visitor(&mut fields));
        let msg = fields.remove("msg").unwrap_or(Value::String(String::new()));

        let time = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let level = match *event.metadata().level() {
            Level::ERROR => "ERROR",
            Level::WARN => "WARN",
            Level::INFO => "INFO",
            Level::DEBUG | Level::TRACE => "DEBUG",
        };
        let mut line = format!(r#"{{"time":"{time}","level":"{level}","msg":{msg}"#);
        for (k, v) in &fields {
            let _ = write!(line, ",{}:{v}", Value::String(k.clone()));
        }
        line.push_str("}\n");
        if self.captured {
            print!("{line}");
            return;
        }
        // Losing a log line to a closed stdout is not worth failing the caller.
        let _ = std::io::stdout().lock().write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(parse_level("debug"), Some(LevelFilter::DEBUG));
        assert_eq!(parse_level("INFO"), Some(LevelFilter::INFO));
        assert_eq!(parse_level("warn"), Some(LevelFilter::WARN));
        assert_eq!(parse_level("Error"), Some(LevelFilter::ERROR));
        assert_eq!(parse_level("info+4"), Some(LevelFilter::WARN));
        assert_eq!(parse_level("debug-4"), Some(LevelFilter::DEBUG));
        assert_eq!(parse_level("info-2"), Some(LevelFilter::INFO));
        assert_eq!(parse_level("verbose"), None);
    }
}
