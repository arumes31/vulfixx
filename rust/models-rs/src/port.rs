//! The Rust port of `internal/models/`.
//!
//! Matches the Go original byte for byte, including Go's base64 error offsets and
//! the byte-wise first-letter handling of `capitalize`.

#![forbid(unsafe_code)]

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

/// `CommonCWEMap` (`internal/models/cwe.go`).
const COMMON_CWE: &[(&str, &str)] = &[
    (
        "CWE-119",
        "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    ),
    ("CWE-125", "Out-of-bounds Read"),
    ("CWE-20", "Improper Input Validation"),
    (
        "CWE-200",
        "Exposure of Sensitive Information to an Unauthorized Actor",
    ),
    (
        "CWE-22",
        "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    ),
    ("CWE-269", "Improper Privilege Management"),
    ("CWE-287", "Improper Authentication"),
    ("CWE-352", "Cross-Site Request Forgery (CSRF)"),
    ("CWE-416", "Use After Free"),
    ("CWE-476", "NULL Pointer Dereference"),
    ("CWE-502", "Deserialization of Untrusted Data"),
    (
        "CWE-78",
        "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    ),
    ("CWE-787", "Out-of-bounds Write"),
    (
        "CWE-79",
        "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    ),
    ("CWE-862", "Missing Authorization"),
    ("CWE-863", "Incorrect Authorization"),
    (
        "CWE-89",
        "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    ),
    (
        "CWE-94",
        "Improper Control of Generation of Code ('Code Injection')",
    ),
    ("CWE-178", "Improper Handling of Case Sensitivity"),
    (
        "CWE-732",
        "Incorrect Permission Assignment for Critical Resource",
    ),
    (
        "CWE-611",
        "Improper Restriction of XML External Entity Reference",
    ),
    ("CWE-190", "Integer Overflow or Wraparound"),
    ("CWE-400", "Uncontrolled Resource Consumption"),
    (
        "CWE-601",
        "URL Redirection to Untrusted Site ('Open Redirect')",
    ),
    ("CWE-295", "Improper Certificate Validation"),
    ("CWE-312", "Cleartext Storage of Sensitive Information"),
    (
        "CWE-327",
        "Use of a Broken or Risky Cryptographic Algorithm",
    ),
    ("CWE-426", "Untrusted Search Path"),
    ("CWE-434", "Unrestricted Upload of File with Dangerous Type"),
    (
        "CWE-532",
        "Insertion of Sensitive Information into Log File",
    ),
    ("CWE-668", "Exposure of Resource to Wrong Sphere"),
    (
        "CWE-770",
        "Allocation of Resources Without Limits or Throttling",
    ),
    ("CWE-918", "Server-Side Request Forgery (SSRF)"),
    (
        "CWE-120",
        "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    ),
    ("CWE-131", "Incorrect Calculation of Buffer Size"),
    (
        "CWE-209",
        "Generation of Error Message Containing Sensitive Information",
    ),
    ("CWE-326", "Inadequate Encryption Strength"),
    ("CWE-330", "Use of Insufficiently Random Values"),
    (
        "CWE-362",
        "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
    ),
    ("CWE-415", "Double Free"),
    ("CWE-617", "Reachable Assertion"),
    (
        "CWE-917",
        "Improper Neutralization of Special Elements used in an Expression Language Statement ('Expression Language Injection')",
    ),
];

/// Port of `DecryptWebhook` (`internal/models/crypto.go:73`): the legacy SESSION_KEY scheme.
pub fn decrypt_webhook(crypto_text: String) -> Result<String, String> {
    if crypto_text.is_empty() {
        return Ok(String::new());
    }
    let raw_key = std::env::var("SESSION_KEY").unwrap_or_default();
    if raw_key.is_empty() {
        return Err("missing SESSION_KEY".to_string());
    }
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"vulfixx-salt-v1"), raw_key.as_bytes())
        .expand(b"webhook-encryption", &mut key)
        .map_err(|e| e.to_string())?;
    let gcm = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let data = go_base64_url_decode(crypto_text.as_bytes())?;
    if data.len() < 12 {
        return Err("ciphertext too short".to_string());
    }
    let (nonce, body) = data.split_at(12);
    let plain = gcm
        .decrypt(Nonce::from_slice(nonce), body)
        .map_err(|_| "cipher: message authentication failed".to_string())?;
    Ok(String::from_utf8_lossy(&plain).into_owned())
}

/// Go's `base64.URLEncoding.DecodeString` (padded, not strict): newlines are skipped
/// and errors report the byte offset Go reports.
fn go_base64_url_decode(src: &[u8]) -> Result<Vec<u8>, String> {
    let corrupt = |at: usize| format!("illegal base64 data at input byte {at}");
    let value = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let skip_newlines = |mut i: usize| {
        while i < src.len() && (src[i] == b'\n' || src[i] == b'\r') {
            i += 1;
        }
        i
    };
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    let mut si = 0;
    loop {
        let mut quantum = [0u32; 4];
        let mut dlen = 4;
        let mut trailing: Option<usize> = None;
        let mut j = 0;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Ok(out);
                }
                // URLEncoding pads, so a short final quantum is corrupt.
                return Err(corrupt(si - j));
            }
            let c = src[si];
            si += 1;
            if let Some(v) = value(c) {
                quantum[j] = v;
                j += 1;
                continue;
            }
            if c == b'\n' || c == b'\r' {
                continue;
            }
            if c != b'=' || j < 2 {
                return Err(corrupt(si - 1));
            }
            if j == 2 {
                // "==" expected; the first '=' is consumed.
                si = skip_newlines(si);
                if si == src.len() {
                    return Err(corrupt(src.len()));
                }
                if src[si] != b'=' {
                    return Err(corrupt(si - 1));
                }
                si += 1;
            }
            si = skip_newlines(si);
            if si < src.len() {
                trailing = Some(si);
            }
            dlen = j;
            break;
        }
        let val = (quantum[0] << 18) | (quantum[1] << 12) | (quantum[2] << 6) | quantum[3];
        let bytes = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
        out.extend_from_slice(&bytes[..dlen - 1]);
        if let Some(at) = trailing {
            return Err(corrupt(at));
        }
        if dlen < 4 {
            return Ok(out);
        }
    }
}

/// Port of `GetCWEName` (`internal/models/cwe.go:50`).
pub fn get_cwe_name(cwe_id: String, existing_name: String) -> Result<String, String> {
    if !matches!(
        existing_name.as_str(),
        "" | "Unknown" | "NVD-CWE-noinfo" | "NVD-CWE-Other"
    ) {
        return Ok(existing_name);
    }
    if let Some((_, name)) = COMMON_CWE.iter().find(|(id, _)| *id == cwe_id) {
        return Ok((*name).to_string());
    }
    Ok(match cwe_id.as_str() {
        "NVD-CWE-noinfo" => "Insufficient Information",
        "NVD-CWE-Other" => "Other Vulnerability Type",
        _ => "Vulnerability Type Unspecified",
    }
    .to_string())
}

/// Port of `ParseCPE` (`internal/models/models.go:563`): `[vendor, product, version, type]`.
pub fn parse_cpe(cpe: String) -> Result<serde_json::Value, String> {
    let parts: Vec<&str> = cpe.split(':').collect();
    if parts.len() < 5 {
        return Ok(serde_json::json!(["", "", "", ""]));
    }
    let vendor = if parts[3].to_lowercase() == "canonical" {
        "Ubuntu".to_string()
    } else {
        capitalize(&parts[3].replace('_', " "))
    };
    let product = capitalize(&parts[4].replace('_', " "));
    let version = match parts.get(5) {
        Some(&"-") | Some(&"*") | None => "",
        Some(v) => v,
    };
    Ok(serde_json::json!([vendor, product, version, parts[2]]))
}

/// Port of `NormalizeName` (`internal/models/models.go:634`).
pub fn normalize_name(name: String) -> Result<String, String> {
    Ok(capitalize(name.trim_matches(char::is_whitespace)))
}

/// Go's `capitalize`: per whitespace-separated word, upper-case the first byte and
/// lower-case the rest. Like Go, a non-ASCII first letter is split at its first byte,
/// and every invalid byte that leaves becomes U+FFFD.
pub fn capitalize(s: &str) -> String {
    s.split_whitespace()
        .map(|word| {
            let bytes = word.as_bytes();
            let first = if bytes[0].is_ascii() {
                char::from(bytes[0].to_ascii_uppercase()).to_string()
            } else {
                '\u{FFFD}'.to_string()
            };
            first + &go_to_lower(&bytes[1..])
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Go's `strings.ToLower` on raw bytes: simple (one-to-one) case mapping, and each
/// invalid byte becomes U+FFFD.
fn go_to_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            // Rust's full mapping turns U+0130 into two characters; Go maps it to 'i'.
            match c {
                '\u{0130}' => out.push('i'),
                c => out.extend(c.to_lowercase()),
            }
        }
        for _ in chunk.invalid() {
            out.push('\u{FFFD}');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// CVE model and its methods (`internal/models/models.go`), reached through the
// recording shim `internal/models/port_shim.go`.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::sync::LazyLock;

/// Go's json.Unmarshal leaves a field at its zero value for `null`.
fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct CpeMatch {
    #[serde(default, deserialize_with = "null_default")]
    pub criteria: String,
    #[serde(
        rename = "versionStartIncluding",
        default,
        deserialize_with = "null_default"
    )]
    pub version_start_including: String,
    #[serde(
        rename = "versionStartExcluding",
        default,
        deserialize_with = "null_default"
    )]
    pub version_start_excluding: String,
    #[serde(
        rename = "versionEndIncluding",
        default,
        deserialize_with = "null_default"
    )]
    pub version_end_including: String,
    #[serde(
        rename = "versionEndExcluding",
        default,
        deserialize_with = "null_default"
    )]
    pub version_end_excluding: String,
    #[serde(default, deserialize_with = "null_default")]
    pub vulnerable: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct ConfigNode {
    #[serde(default, deserialize_with = "null_default")]
    pub operator: String,
    #[serde(rename = "cpeMatch", default, deserialize_with = "null_default")]
    pub cpe_match: Vec<CpeMatch>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct CveConfiguration {
    #[serde(default, deserialize_with = "null_default")]
    pub nodes: Vec<ConfigNode>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct AffectedProduct {
    #[serde(default, deserialize_with = "null_default")]
    pub vendor: String,
    #[serde(default, deserialize_with = "null_default")]
    pub product: String,
    #[serde(default, deserialize_with = "null_default")]
    pub version: String,
    #[serde(rename = "type", default, deserialize_with = "null_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "null_default")]
    pub unconfirmed: bool,
}

/// The fields of `models.CVE` the methods read; the rest are ported with the DB layer.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Cve {
    #[serde(default, deserialize_with = "null_default")]
    pub cve_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub description: String,
    #[serde(default, deserialize_with = "null_default")]
    pub references: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub configurations: Vec<CveConfiguration>,
    #[serde(default, deserialize_with = "null_default")]
    pub vendor: String,
    #[serde(default, deserialize_with = "null_default")]
    pub product: String,
    #[serde(default)]
    pub affected_products: Option<Vec<AffectedProduct>>,
    #[serde(default)]
    pub osint_data: Option<Map<String, Value>>,
    #[serde(default)]
    pub vendor_advisories: Option<Map<String, Value>>,
}

const KNOWN_VENDOR_PRODUCTS: &[(&str, &[&str])] = &[
    (
        "Fortinet",
        &[
            "FortiGate",
            "FortiManager",
            "FortiAnalyzer",
            "FortiOS",
            "FortiProxy",
            "FortiMail",
            "FortiWeb",
            "FortiEDR",
            "FortiSIEM",
            "FortiSandbox",
        ],
    ),
    (
        "Cisco",
        &[
            "IOS",
            "IOS XE",
            "IOS XR",
            "ASA",
            "NX-OS",
            "ACI",
            "Duo",
            "Umbrella",
            "Webex",
            "AnyConnect",
        ],
    ),
    (
        "Microsoft",
        &[
            "Windows",
            "Office",
            "Exchange",
            "SharePoint",
            "Azure",
            "IIS",
            "SQL Server",
            ".NET",
            "Edge",
        ],
    ),
    (
        "Apache",
        &[
            "Tomcat",
            "HTTP Server",
            "Kafka",
            "Struts",
            "Log4j",
            "Spark",
            "Hadoop",
            "Flink",
        ],
    ),
    (
        "VMware",
        &[
            "vCenter Server",
            "vCenter",
            "ESXi",
            "Workstation",
            "Fusion",
            "NSX",
            "Horizon",
        ],
    ),
    ("Linux", &["Kernel"]),
    ("Red Hat", &["Enterprise Linux", "OpenShift", "JBoss"]),
    (
        "Oracle",
        &["Java", "MySQL", "VirtualBox", "WebLogic", "Database"],
    ),
    ("Google", &["Chrome", "Android"]),
    ("Apple", &["iOS", "macOS", "Safari", "Xcode"]),
    ("Mozilla", &["Firefox"]),
    ("Grafana", &["Grafana"]),
];

/// `CVE-\d{4}-\d+` with Go's ASCII-only `\d`.
static CVE_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"CVE-[0-9]{4}-[0-9]+").expect("static regex"));

fn parse_cpe_parts(cpe: &str) -> [String; 4] {
    match parse_cpe(cpe.to_string()) {
        Ok(Value::Array(a)) => {
            let s = |i: usize| {
                a.get(i)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            [s(0), s(1), s(2), s(3)]
        }
        _ => Default::default(),
    }
}

fn format_version_range(m: &CpeMatch) -> String {
    let mut parts = Vec::new();
    for (prefix, v) in [
        ("\u{2265}", &m.version_start_including),
        (">", &m.version_start_excluding),
        ("\u{2264}", &m.version_end_including),
        ("<", &m.version_end_excluding),
    ] {
        if !v.is_empty() {
            parts.push(format!("{prefix}{v}"));
        }
    }
    parts.join(" ")
}

/// Go's `strings.Trim(s, ".,;:()")`.
fn trim_punct(s: &str) -> &str {
    s.trim_matches(|c| ".,;:()".contains(c))
}

fn detect_product_from_description(desc: &str) -> (String, String) {
    let (mut best_vendor, mut best_product) = ("", "");
    for (vendor, products) in KNOWN_VENDOR_PRODUCTS {
        for product in *products {
            if desc.contains(product) && product.len() > best_product.len() {
                (best_vendor, best_product) = (vendor, product);
            }
        }
    }
    if !best_product.is_empty() {
        return (best_vendor.to_string(), best_product.to_string());
    }
    let lower = go_to_lower(desc.as_bytes());
    for (vendor, _) in KNOWN_VENDOR_PRODUCTS {
        if lower.contains(&vendor.to_lowercase()) {
            return (vendor.to_string(), String::new());
        }
    }
    let words: Vec<&str> = desc.split_whitespace().collect();
    let upper_start = |w: &str| w.as_bytes().first().is_some_and(u8::is_ascii_uppercase);
    for i in 0..words.len().saturating_sub(2) {
        // strings.EqualFold(words[i], "in")
        if !words[i].eq_ignore_ascii_case("in") || words[i].chars().count() != 2 {
            continue;
        }
        let (vendor, product) = (trim_punct(words[i + 1]), trim_punct(words[i + 2]));
        if vendor.len() > 2 && upper_start(product) {
            return (capitalize(vendor), capitalize(product));
        }
    }
    for pair in words.windows(2) {
        if pair[0].len() > 2 && upper_start(pair[0]) && upper_start(pair[1]) {
            return (pair[0].to_string(), pair[1].to_string());
        }
    }
    (String::new(), String::new())
}

impl Cve {
    fn matches(&self) -> impl Iterator<Item = &CpeMatch> {
        self.configurations
            .iter()
            .flat_map(|c| &c.nodes)
            .flat_map(|n| &n.cpe_match)
    }

    /// `GetDetectedProduct`: a vulnerable CPE first, then the first CPE, then the description.
    pub fn detected_product(&self) -> (String, String) {
        let mut first = None;
        for m in self.matches().filter(|m| !m.criteria.is_empty()) {
            if m.vulnerable {
                let [v, p, ..] = parse_cpe_parts(&m.criteria);
                return (v, p);
            }
            first.get_or_insert(&m.criteria);
        }
        if let Some(c) = first {
            let [v, p, ..] = parse_cpe_parts(c);
            return (v, p);
        }
        detect_product_from_description(&self.description)
    }

    /// `GetAffectedProducts`; `None` is Go's nil slice.
    pub fn affected_products_list(&self) -> Option<Vec<AffectedProduct>> {
        let mut products: Vec<AffectedProduct> = self
            .matches()
            .filter(|m| !m.criteria.is_empty())
            .map(|m| {
                let [vendor, product, exact, _] = parse_cpe_parts(&m.criteria);
                let range = format_version_range(m);
                AffectedProduct {
                    vendor,
                    product,
                    version: if range.is_empty() { exact } else { range },
                    ..Default::default()
                }
            })
            .collect();
        if products.is_empty() {
            if let Some(stored) = self.affected_products.as_ref().filter(|p| !p.is_empty()) {
                return Some(stored.clone());
            }
            if self.vendor.is_empty() && self.product.is_empty() {
                return None;
            }
            products.push(AffectedProduct {
                vendor: self.vendor.clone(),
                product: self.product.clone(),
                unconfirmed: true,
                ..Default::default()
            });
        }
        Some(products)
    }

    /// `GetLineage`: CVE ids from the description, references and OSINT related_cves.
    pub fn lineage(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::from([self.cve_id.clone()]);
        let related = self
            .osint_data
            .as_ref()
            .and_then(|o| o.get("related_cves"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string);
        let found = std::iter::once(self.description.as_str())
            .chain(self.references.iter().map(String::as_str))
            .flat_map(|s| CVE_RE.find_iter(s).map(|m| m.as_str().to_string()))
            .chain(related);
        found
            .map(|s| s.to_uppercase())
            .filter(|s| seen.insert(s.clone()))
            .collect()
    }

    /// `GetCPEs`: distinct CPE criteria in order.
    pub fn cpes(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        self.matches()
            .filter(|m| !m.criteria.is_empty() && seen.insert(m.criteria.clone()))
            .map(|m| m.criteria.clone())
            .collect()
    }

    /// `AddAffectedProduct`: fills an empty version of an existing vendor+product, or appends.
    pub fn add_affected_product(
        &mut self,
        vendor: &str,
        product: &str,
        version: &str,
        unconfirmed: bool,
    ) {
        let list = self.affected_products.get_or_insert_with(Vec::new);
        if let Some(p) = list
            .iter_mut()
            .find(|p| p.vendor == vendor && p.product == product)
        {
            if p.version.is_empty() && !version.is_empty() {
                p.version = version.to_string();
            }
            return;
        }
        list.push(AffectedProduct {
            vendor: vendor.into(),
            product: product.into(),
            version: version.into(),
            unconfirmed,
            ..Default::default()
        });
    }

    /// `GetVendorAdvisory`: the vendor's entry when it is an object.
    pub fn vendor_advisory(&self, vendor: &str) -> Option<&Map<String, Value>> {
        self.vendor_advisories.as_ref()?.get(vendor)?.as_object()
    }
}

/// Go's `json.Marshal`: HTML-sensitive characters escaped, map keys sorted.
pub fn go_json<T: Serialize>(v: &T) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Go's json.Unmarshal into a struct: `null` gives the zero value; only an object
/// decodes (serde would also accept an array as a struct).
fn decode_cve(cve_json: &str) -> Option<Cve> {
    match serde_json::from_str::<Value>(cve_json).ok()? {
        Value::Null => Some(Cve::default()),
        v @ Value::Object(_) => serde_json::from_value(v).ok(),
        _ => None,
    }
}

/// Port of `PortCVEDetectedProduct` (`internal/models/port_shim.go:21`).
pub fn port_cve_detected_product(cve_json: String) -> Result<serde_json::Value, String> {
    let (v, p) = decode_cve(&cve_json)
        .map(|c| c.detected_product())
        .unwrap_or_default();
    Ok(serde_json::json!([v, p]))
}

/// Port of `PortCVEAffectedProducts` (`internal/models/port_shim.go:30`).
pub fn port_cve_affected_products(cve_json: String) -> Result<String, String> {
    Ok(decode_cve(&cve_json)
        .map(|c| go_json(&c.affected_products_list()))
        .unwrap_or_default())
}

/// Port of `PortCVELineage` (`internal/models/port_shim.go:39`).
pub fn port_cve_lineage(cve_json: String) -> Result<String, String> {
    Ok(decode_cve(&cve_json)
        .map(|c| go_json(&nil_if_empty(c.lineage())))
        .unwrap_or_default())
}

/// Port of `PortCVECPEs` (`internal/models/port_shim.go:48`).
pub fn port_cvecp_es(cve_json: String) -> Result<String, String> {
    Ok(decode_cve(&cve_json)
        .map(|c| go_json(&nil_if_empty(c.cpes())))
        .unwrap_or_default())
}

/// Go builds these lists by appending to a nil slice: empty marshals as `null`.
fn nil_if_empty<T>(v: Vec<T>) -> Option<Vec<T>> {
    (!v.is_empty()).then_some(v)
}

/// Port of `PortCVEAddAffectedProduct` (`internal/models/port_shim.go:57`).
pub fn port_cve_add_affected_product(
    cve_json: String,
    vendor: String,
    product: String,
    version: String,
    unconfirmed: bool,
) -> Result<String, String> {
    Ok(decode_cve(&cve_json)
        .map(|mut c| {
            c.add_affected_product(&vendor, &product, &version, unconfirmed);
            go_json(&c.affected_products)
        })
        .unwrap_or_default())
}

/// Port of `PortCVEVendorAdvisory` (`internal/models/port_shim.go:67`).
pub fn port_cve_vendor_advisory(cve_json: String, vendor: String) -> Result<String, String> {
    Ok(decode_cve(&cve_json)
        .map(|c| {
            let has = c.vendor_advisories.as_ref().is_some_and(|m| !m.is_empty());
            go_json(&serde_json::json!({"advisory": c.vendor_advisory(&vendor), "has": has}))
        })
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_go_errors() {
        assert_eq!(go_base64_url_decode(b"YWJj").as_deref(), Ok(&b"abc"[..]));
        assert_eq!(go_base64_url_decode(b"YQ==").as_deref(), Ok(&b"a"[..]));
        assert_eq!(go_base64_url_decode(b"YW\nJj").as_deref(), Ok(&b"abc"[..]));
        assert_eq!(
            go_base64_url_decode(b"YQ").unwrap_err(),
            "illegal base64 data at input byte 0"
        );
        assert_eq!(
            go_base64_url_decode(b"a+/b").unwrap_err(),
            "illegal base64 data at input byte 1"
        );
    }

    #[test]
    fn capitalize_like_go() {
        assert_eq!(capitalize("hello   WORLD"), "Hello World");
        assert_eq!(capitalize("élan"), "\u{FFFD}\u{FFFD}lan");
        assert_eq!(capitalize(""), "");
    }
}
