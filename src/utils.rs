use crate::{QueryOptions, types};

/// Percent-encodes a query parameter value (everything except RFC 3986 unreserved characters).
pub(crate) fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub(crate) fn add_query_option_params(
    uri: &mut String,
    query_opts: &QueryOptions,
    mut separator: char,
) {
    if let Some(ns) = &query_opts.namespace
        && !ns.is_empty()
    {
        uri.push_str(&format!("{}ns={}", separator, encode_query_value(ns)));
        separator = '&';
    }
    if let Some(dc) = &query_opts.datacenter
        && !dc.is_empty()
    {
        uri.push_str(&format!("{}dc={}", separator, encode_query_value(dc)));
        separator = '&';
    }
    if let Some(idx) = query_opts.index {
        uri.push_str(&format!("{}index={}", separator, idx));
        separator = '&';
        if let Some(wait) = query_opts.wait {
            uri.push_str(&format!(
                "{}wait={}",
                separator,
                types::duration_as_string(&wait)
            ));
        }
    }
}

pub(crate) fn add_namespace_and_datacenter<'a>(
    mut url: String,
    namespace: &'a str,
    datacenter: &'a str,
) -> String {
    if !namespace.is_empty() {
        url.push_str(&format!("&ns={}", encode_query_value(namespace)));
    }
    if !datacenter.is_empty() {
        url.push_str(&format!("&dc={}", encode_query_value(datacenter)));
    }

    url
}

pub(crate) fn add_query_param_separator(mut url: String, already_added: bool) -> String {
    if already_added {
        url.push('&');
    } else {
        url.push('?');
    }

    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_reserved_characters() {
        assert_eq!(
            encode_query_value(r#"Service.Tags contains "a&b""#),
            "Service.Tags%20contains%20%22a%26b%22"
        );
    }
}
