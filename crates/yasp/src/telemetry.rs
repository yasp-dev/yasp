//! OpenTelemetry trace export (OTLP over HTTP), on when `OTEL_EXPORTER_OTLP_ENDPOINT` or
//! `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set. Everything else follows the standard
//! `OTEL_*` variables: `OTEL_EXPORTER_OTLP_HEADERS` for auth, `OTEL_TRACES_SAMPLER` and
//! `OTEL_TRACES_SAMPLER_ARG` for sampling, `OTEL_SERVICE_NAME` (default `yasp`) and
//! `OTEL_RESOURCE_ATTRIBUTES`. Spans are the same ones the logs show: HTTP requests, engine
//! work, notification sends and database queries, filtered by `RUST_LOG`.

use opentelemetry::KeyValue;
use opentelemetry_otlp::SpanExporter;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;

fn set(key: &str) -> bool {
    std::env::var_os(key).is_some_and(|v| !v.is_empty())
}

/// The tracer provider, when an OTLP endpoint is configured.
///
/// # Errors
/// The exporter couldn't be built (a malformed endpoint or header).
pub fn provider() -> anyhow::Result<Option<SdkTracerProvider>> {
    if !set("OTEL_EXPORTER_OTLP_ENDPOINT") && !set("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") {
        return Ok(None);
    }
    yasp_checks::install_crypto_provider();
    let exporter = SpanExporter::builder().with_http().build()?;
    let mut resource = Resource::builder()
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")));
    if !set("OTEL_SERVICE_NAME") {
        resource = resource.with_service_name("yasp");
    }
    Ok(Some(
        SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(resource.build())
            .build(),
    ))
}
