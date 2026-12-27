//! Prints this crate's warnings for programs without a `tracing` subscriber
//! of their own.
//!
//! Only events of this crate pass: they name servers, never settings. Other
//! crates' events may carry packet payloads or addresses, so they stay off.
//! Libraries never install it; a program's `main` does.

use std::fmt::{self, Write as _};
use std::io;
use std::sync::Mutex;

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Writes this crate's warnings and errors to standard error for the rest of
/// the process. Does nothing when a subscriber is already installed.
pub fn print_warnings_to_stderr() {
    // The only error is that one is installed, which then keeps receiving.
    let _ = tracing::subscriber::set_global_default(warning_subscriber(io::stderr()));
}

/// The subscriber of [`print_warnings_to_stderr`] over any writer: one line
/// per event, no spans.
pub fn warning_subscriber<W>(writer: W) -> impl Subscriber + Send + Sync
where
    W: io::Write + Send + 'static,
{
    WarningPrinter(Mutex::new(writer))
}

struct WarningPrinter<W>(Mutex<W>);

impl<W: io::Write + Send + 'static> Subscriber for WarningPrinter<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let target = metadata.target();
        metadata.is_event()
            && *metadata.level() <= Level::WARN
            && (target == "transport_tls" || target.starts_with("transport_tls::"))
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::WARN)
    }

    fn event(&self, event: &Event<'_>) {
        let level = if *event.metadata().level() == Level::ERROR {
            "error"
        } else {
            "warning"
        };
        let mut line = Line {
            message: String::new(),
            fields: String::new(),
        };
        event.record(&mut line);
        let line = format!("{level}: {}{}\n", line.message, line.fields);
        let mut writer = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A closed standard error must not stop the program.
        let _ = writer.write_all(line.as_bytes());
    }

    // Spans are not enabled, so none of these is reached with a real span.
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

struct Line {
    message: String,
    fields: String,
}

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        // Writing to a String does not fail. `Debug` quotes and escapes
        // strings, so a value cannot add lines of its own.
        let _ = if field.name() == "message" {
            write!(self.message, "{value:?}")
        } else {
            write!(self.fields, " {}={value:?}", field.name())
        };
    }
}
