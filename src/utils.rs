use crate::{QueryOptions, types};

pub(crate) fn add_query_option_params(
    uri: &mut String,
    query_opts: &QueryOptions,
    mut separator: char,
) {
    if let Some(ns) = &query_opts.namespace
        && !ns.is_empty()
    {
        uri.push_str(&format!("{}ns={}", separator, ns));
        separator = '&';
    }
    if let Some(dc) = &query_opts.datacenter
        && !dc.is_empty()
    {
        uri.push_str(&format!("{}dc={}", separator, dc));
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
        add_query_param(&mut url, &format!("ns={}", namespace));
    }
    if !datacenter.is_empty() {
        add_query_param(&mut url, &format!("dc={}", datacenter));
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

/// Appends a query parameter, with `?` for the first one and `&` for the rest.
pub(crate) fn add_query_param(url: &mut String, param: &str) {
    url.push(if url.contains('?') { '&' } else { '?' });
    url.push_str(param);
}
