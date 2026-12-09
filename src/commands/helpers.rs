use artifact_keeper_sdk::ClientRepositoriesExt;
use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use miette::{IntoDiagnostic, Result};
use serde::Serialize;

use crate::cli::GlobalArgs;
use crate::error::AkError;
use crate::output::{self, OutputFormat};

/// Create a new table with the standard preset and headers.
pub fn new_table(headers: Vec<&str>) -> Table {
    let mut table = Table::new();
    table
        .load_style(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(headers);
    table
}

/// Format a UUID as an 8-character short ID.
pub fn short_id(id: &uuid::Uuid) -> String {
    id.to_string()[..8].to_string()
}

/// A failure from talking to the server, which can say which kind it was. Goes by
/// the error's type and status, not its text: a server's message can say anything.
pub trait RequestFailure: std::fmt::Display {
    /// The status, when the server answered.
    fn http_status(&self) -> Option<reqwest::StatusCode>;
    /// True when no answer came: connecting, DNS, TLS, a timeout or a broken stream.
    fn is_network(&self) -> bool;
}

impl RequestFailure for artifact_keeper_sdk::Error {
    fn http_status(&self) -> Option<reqwest::StatusCode> {
        self.status()
    }

    fn is_network(&self) -> bool {
        self.is_communication()
    }
}

impl RequestFailure for reqwest::Error {
    fn http_status(&self) -> Option<reqwest::StatusCode> {
        self.status()
    }

    fn is_network(&self) -> bool {
        !self.is_decode() && !self.is_builder()
    }
}

/// The `AkError` for a failed response, by its status.
fn by_status(status: reqwest::StatusCode, message: String) -> AkError {
    match status {
        reqwest::StatusCode::UNAUTHORIZED => AkError::NotAuthenticated(message),
        reqwest::StatusCode::FORBIDDEN => AkError::Forbidden(message),
        reqwest::StatusCode::NOT_FOUND => AkError::NotFound(message),
        _ => AkError::ServerError(message),
    }
}

/// `message` as the `AkError` for the kind of failure `e` is.
pub fn classified(message: String, e: &impl RequestFailure) -> AkError {
    match e.http_status() {
        Some(status) => by_status(status, message),
        None if e.is_network() => AkError::NetworkError(message),
        None => AkError::ServerError(message),
    }
}

/// Map an SDK error to an AkError with a descriptive message.
pub fn sdk_err(action: &str, e: impl RequestFailure) -> AkError {
    classified(format!("Failed to {action}: {e}"), &e)
}

/// A raw request that got no answer: the cause, without the URL, which can hold a
/// token (`ak pkg conda --token-in-url`).
pub fn network_err(action: &str, e: reqwest::Error) -> AkError {
    let e = e.without_url();
    let mut message = format!("Failed to {action}: {e}");
    let mut source = std::error::Error::source(&e);
    while let Some(cause) = source {
        message.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    AkError::NetworkError(message)
}

/// The server answered, and its response isn't what the API says it should be.
pub fn bad_response(action: &str, e: impl std::fmt::Display) -> AkError {
    AkError::ServerError(format!("Failed to {action}: {e}"))
}

/// An error for a failed raw HTTP call, in the form `sdk_err` gives SDK errors:
/// the status and the server's message rather than its raw JSON.
pub fn raw_err(action: &str, status: reqwest::StatusCode, body: &str) -> AkError {
    let message = match artifact_keeper_sdk::error::server_message(body.as_bytes()) {
        Some(message) => format!("{action}: {status}: {message}"),
        None => format!("{action}: {status}"),
    };
    by_status(status, message)
}

/// The error for a failure the server reported in a 2xx response. The caller has
/// already printed the response, so this is what tells a script it didn't work. A
/// server chooses these words, and a terminal displays them.
pub fn reported_failure(what: &str) -> miette::Report {
    AkError::ReportedFailure(crate::output::sanitize_terminal(what)).into()
}

/// Write bytes to stdout, as `-o -` does, right away. A reader that has gone away,
/// as `head` does, comes back as `AkError::Io` and `main` treats that as done.
pub fn write_stdout(bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| AkError::Io(e).into())
}

/// Fail if the `errors` in a 2xx response aren't empty.
pub fn fail_on_errors(what: &str, errors: &[String]) -> Result<()> {
    const SHOWN: usize = 5;
    if errors.is_empty() {
        return Ok(());
    }
    let mut message = format!("{what} finished with {} error(s): ", errors.len());
    message.push_str(&errors[..errors.len().min(SHOWN)].join("; "));
    if errors.len() > SHOWN {
        message.push_str("; and more in the output above");
    }
    Err(reported_failure(&message))
}

/// How long a command waits between tries for a proxied path the server hasn't recorded
/// yet. A server answers a download, or the 409 for a held one, before it has recorded
/// the path, for as long as it takes to fetch and store it.
pub const PROXY_RECORD_WAITS: [std::time::Duration; 4] = [
    std::time::Duration::from_millis(250),
    std::time::Duration::from_millis(500),
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(2),
];

/// What to add to the error when a proxied path still isn't recorded after those waits.
pub const PROXY_NOT_RECORDED_HINT: &str = "If this path was only just downloaded, or a download \
     of it just got a 409, the server may still be recording it, which takes as long as \
     fetching it from upstream. Try again shortly.";

/// Whether a 404 means the server has no finished record of a cached path, as opposed to
/// no such repository, which is also a 404 and isn't worth a wait. The server words this
/// differently per route.
pub fn is_proxy_path_not_recorded(status: reqwest::StatusCode, message: Option<&str>) -> bool {
    status == reqwest::StatusCode::NOT_FOUND
        && matches!(
            message,
            Some(
                "No cached artifact at that path"
                    | "No proxy-cached artifact at that path"
                    | "No proxy-cached artifact at that path in this repository."
            )
        )
}

/// Emit the result of a mutation (create/update/delete) honoring the output
/// format so results are machine-consumable.
///
/// - `Quiet`: prints just the `id` to stdout (for scripting `$(... )` capture).
/// - `Json`/`Yaml`: renders the full `value` object to **stdout** so callers can
///   pipe it to `jq` and extract the created/updated ID.
/// - `Table`: prints the human-readable `human` message to **stderr** (leaving
///   stdout clean).
pub fn emit_mutation<T: Serialize>(value: &T, id: &str, human: &str, global: &GlobalArgs) {
    match global.format {
        OutputFormat::Quiet => println!("{id}"),
        OutputFormat::Json | OutputFormat::Yaml => {
            println!("{}", output::render(value, &global.format, None));
        }
        OutputFormat::Table => eprintln!("{human}"),
    }
}

/// The `exp` claim of a JWT, read without verifying the signature, or `None` if
/// the token isn't a JWT with one. Only for telling a user when their own token
/// runs out: the server is what decides whether a token is good.
pub fn decode_jwt_expiry(token: &str) -> Option<i64> {
    decode_jwt_claims(token)?.get("exp")?.as_i64()
}

/// The claims of a JWT, read without verifying the signature, or `None` if the
/// token isn't one. Only for explaining things to the user about their own token.
pub fn decode_jwt_claims(token: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// [`emit_mutation`] for a response captured with
/// `artifact_keeper_sdk::raw::capture`: JSON and YAML show the body the server sent.
pub fn emit_mutation_raw<T: Serialize>(
    raw: Option<&[u8]>,
    value: &T,
    id: &str,
    human: &str,
    global: &GlobalArgs,
) {
    match global.format {
        OutputFormat::Quiet => println!("{id}"),
        OutputFormat::Json | OutputFormat::Yaml => {
            println!("{}", output::render_raw(raw, value, &global.format, None));
        }
        OutputFormat::Table => eprintln!("{human}"),
    }
}

/// A server minor, `(major, minor)`: the one a guard below needs.
///
/// `ak` supports the server minor it's generated from and the one before it, so a
/// guard is for what the newer minor brought: on 1.13 (supporting servers 1.13 and
/// 1.12), `(1, 13)` refuses a 1.13-only flag or route on a 1.12 server. Nothing
/// older than the previous minor needs a guard.
pub type Minor = (u64, u64);

/// The version of the instance's server, if it's known to be older than `minor`. An
/// unknown version isn't older: the server still gets to answer for itself.
pub async fn server_older_than(minor: Minor, global: &GlobalArgs) -> Option<String> {
    let version = read_server_version(global).await?;
    let found = super::doctor::major_minor(&version)?;
    (found < minor).then_some(version)
}

/// The instance's server minor, if its version can be read. For a command that does
/// something different on each supported minor, rather than refusing on the older.
pub async fn server_minor(global: &GlobalArgs) -> Option<Minor> {
    let version = read_server_version(global).await?;
    super::doctor::major_minor(&version)
}

async fn read_server_version(global: &GlobalArgs) -> Option<String> {
    let config = crate::config::AppConfig::load().ok()?;
    let (_, instance) = config.resolve_instance(global.instance.as_deref()).ok()?;
    super::doctor::fetch_server_version(instance).await.ok()
}

/// A version as (major, minor, patch), if it has all three.
fn full_version(version: &str) -> Option<Release> {
    let (major, minor) = super::doctor::major_minor(version)?;
    let patch = version
        .trim()
        .trim_start_matches('v')
        .split('.')
        .nth(2)?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

/// Check a flag that an older server would accept and silently drop: the server's
/// version, if it's older than `wanted`. With no version to go on, the flag goes
/// ahead, because the server may well support it, but the user is told. `/health` can
/// be blocked or slow, and then nothing checked it.
pub async fn guard_flags(flags: &str, wanted: Release, global: &GlobalArgs) -> Option<String> {
    let Some(version) = read_server_version(global).await else {
        warn_unchecked(flags, wanted);
        return None;
    };
    let Some(found) = full_version(&version) else {
        warn_unchecked(flags, wanted);
        return None;
    };
    (found < wanted).then_some(version)
}

fn warn_unchecked(flags: &str, (major, minor, patch): Release) {
    eprintln!(
        "Warning: couldn't read this server's version to check {flags}. A server older than \
         {major}.{minor}.{patch} would ignore it."
    );
}

/// Refuse flags that a server older than `minor` would accept and silently drop,
/// before anything changes: it answers 200, so the command would report what never
/// happened.
pub async fn refuse_flags_before(flags: &[&str], minor: Minor, global: &GlobalArgs) -> Result<()> {
    let (major, minor) = minor;
    refuse_flags_below(
        flags,
        (major, minor, 0),
        &format!("{major}.{minor}"),
        global,
    )
    .await
}

/// A server release, `(major, minor, patch)`: for a guard on what a patch release
/// brought, where [`Minor`] is too coarse.
pub type Release = (u64, u64, u64);

/// [`refuse_flags_before`] for a flag a patch release brought: `(1, 12, 4)` refuses it
/// on 1.12.3 and on 1.11, and lets 1.12.4 and newer through.
pub async fn refuse_flags_before_release(
    flags: &[&str],
    release: Release,
    global: &GlobalArgs,
) -> Result<()> {
    let (major, minor, patch) = release;
    refuse_flags_below(flags, release, &format!("{major}.{minor}.{patch}"), global).await
}

async fn refuse_flags_below(
    flags: &[&str],
    wanted: Release,
    named: &str,
    global: &GlobalArgs,
) -> Result<()> {
    if flags.is_empty() {
        return Ok(());
    }
    match guard_flags(&flags.join(", "), wanted, global).await {
        Some(version) => Err(AkError::UnsupportedServer(format!(
            "{} needs a server on {named} or newer. This one is {version}, which would \
             ignore it. Nothing was changed.",
            flags.join(", ")
        ))
        .into()),
        None => Ok(()),
    }
}

/// Split `--scopes` on commas for a token create. Each entry has to say something: a
/// token with no scopes can do nothing an anonymous caller can't, and a 1.13 server
/// refuses one. The names themselves are the server's to check.
pub fn parse_token_scopes(value: &str) -> Result<Vec<String>> {
    let scopes: Vec<String> = value.split(',').map(|s| s.trim().to_string()).collect();
    if scopes.iter().any(String::is_empty) {
        return Err(AkError::Usage(format!(
            "--scopes '{value}' has an empty entry: give one or more scopes separated by \
             commas, such as read:artifacts,write:artifacts, or * for all of your access"
        ))
        .into());
    }
    Ok(scopes)
}

/// `--accepted-grade-status` on a quality gate or promotion rule, refused on a server
/// older than 1.12: it would ignore it, and the gate would pass on the score alone.
pub async fn parse_grade_status(
    value: Option<&str>,
    global: &GlobalArgs,
) -> Result<Option<artifact_keeper_sdk::types::AcceptedGradeStatus>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let status = value.parse().map_err(|_| {
        AkError::Usage(format!(
            "--accepted-grade-status is rated, incomplete or any, not '{value}'"
        ))
    })?;
    refuse_flags_before(&["--accepted-grade-status"], (1, 12), global).await?;
    Ok(Some(status))
}

/// The error for a failed call to a route new in `minor`. A server without the route
/// answers 404 "Repository not found", which names the wrong problem, so a 404 from
/// an older server says what's really wrong. Any other failure is the server's own.
pub async fn since(
    minor: Minor,
    error: artifact_keeper_sdk::Error,
    action: &str,
    command: &str,
    global: &GlobalArgs,
) -> AkError {
    if error.status() == Some(reqwest::StatusCode::NOT_FOUND)
        && let Some(version) = server_older_than(minor, global).await
    {
        return needs_newer(minor, command, &version);
    }
    sdk_err(action, error)
}

/// A result with [`since`] applied to its error, for a command group whose routes are
/// all new in `minor`.
pub async fn or_since<T>(
    minor: Minor,
    result: std::result::Result<T, artifact_keeper_sdk::Error>,
    action: &str,
    command: &str,
    global: &GlobalArgs,
) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(since(minor, error, action, command, global).await.into()),
    }
}

/// [`since`] for a failed raw HTTP call.
#[allow(dead_code)] // For the routes new in 1.12, which come in their own changes.
pub async fn since_raw(
    minor: Minor,
    status: reqwest::StatusCode,
    body: &str,
    action: &str,
    command: &str,
    global: &GlobalArgs,
) -> AkError {
    if status == reqwest::StatusCode::NOT_FOUND
        && let Some(version) = server_older_than(minor, global).await
    {
        return needs_newer(minor, command, &version);
    }
    raw_err(action, status, body)
}

/// [`since`] for a route whose last segment an older server takes for an `{id}`: it
/// answers 400 "UUID parsing failed", not 404.
pub async fn since_any_status(
    minor: Minor,
    error: artifact_keeper_sdk::Error,
    action: &str,
    command: &str,
    global: &GlobalArgs,
) -> AkError {
    if let Some(version) = server_older_than(minor, global).await {
        return needs_newer(minor, command, &version);
    }
    sdk_err(action, error)
}

/// Refuse a command new in `minor` on an older server, before it asks anything. An
/// unknown version goes ahead, and [`since`] words a failure.
pub async fn require_since(minor: Minor, command: &str, global: &GlobalArgs) -> Result<()> {
    match server_older_than(minor, global).await {
        Some(version) => Err(needs_newer(minor, command, &version).into()),
        None => Ok(()),
    }
}

fn needs_newer((major, minor): Minor, command: &str, version: &str) -> AkError {
    AkError::UnsupportedServer(format!(
        "`ak {command}` needs a server on {major}.{minor} or newer. This one is {version}."
    ))
}

/// The bytes of a flag's value: the text itself, `@file` or `@-` for stdin.
pub fn read_inline_or_file(value: &str, flag: &str) -> Result<Vec<u8>> {
    match value.strip_prefix('@') {
        Some("-") => {
            use std::io::Read;
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .read_to_end(&mut bytes)
                .map_err(|e| AkError::Local(format!("{flag}: can't read stdin: {e}")))?;
            Ok(bytes)
        }
        Some(path) => std::fs::read(path)
            .map_err(|e| AkError::Usage(format!("{flag}: can't read '{path}': {e}")).into()),
        None => Ok(value.as_bytes().to_vec()),
    }
}

/// Parse a flag that takes a nested JSON object: text, `@file` or `@-`. A key the
/// type doesn't have, at any depth, is an error rather than something to drop quietly,
/// because the user would believe it had been set.
pub fn parse_json_arg<T>(value: &str, flag: &str) -> Result<T>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    let bytes = read_inline_or_file(value, flag)?;
    let given: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| AkError::Usage(format!("{flag}: invalid JSON: {e}")))?;
    let parsed: T = serde_json::from_value(given.clone())
        .map_err(|e| AkError::Usage(format!("{flag}: {e}")))?;
    let kept = serde_json::to_value(&parsed).into_diagnostic()?;
    if let Some(field) = dropped_field(&given, &kept) {
        return Err(AkError::Usage(format!("{flag}: unknown field '{field}'")).into());
    }
    Ok(parsed)
}

/// The first field of `given`, as a dotted path, that parsing dropped. A field with
/// no value doesn't count, because the type may leave out an empty one when it
/// serializes, and dropping it changes nothing.
fn dropped_field(given: &serde_json::Value, kept: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    match (given, kept) {
        (Value::Object(given), Value::Object(kept)) => {
            given
                .iter()
                .find_map(|(field, value)| match kept.get(field) {
                    Some(kept) => {
                        dropped_field(value, kept).map(|inner| format!("{field}.{inner}"))
                    }
                    None => (!has_no_value(value)).then(|| field.clone()),
                })
        }
        (Value::Array(given), Value::Array(kept)) => given
            .iter()
            .zip(kept)
            .find_map(|(given, kept)| dropped_field(given, kept)),
        _ => None,
    }
}

fn has_no_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::Array(items) => items.is_empty(),
        serde_json::Value::Object(fields) => fields.values().all(has_no_value),
        _ => false,
    }
}

/// Parse a string as a UUID, returning a friendly error with the given label.
pub fn parse_uuid(id: &str, label: &str) -> Result<uuid::Uuid> {
    id.parse()
        .map_err(|_| AkError::Usage(format!("Invalid {label} ID: {id}")).into())
}

/// Parse an optional string as a UUID.
pub fn parse_optional_uuid(id: Option<&str>, label: &str) -> Result<Option<uuid::Uuid>> {
    id.map(|v| parse_uuid(v, label)).transpose()
}

/// Turn what a user typed for a repository into its ID: a UUID is used as it is,
/// and anything else is looked up as a repository key. Use this for every
/// UUID-typed repository parameter, so users can always pass the key they know.
pub async fn resolve_repo_id(
    client: &artifact_keeper_sdk::Client,
    key_or_id: &str,
) -> Result<uuid::Uuid> {
    if let Ok(id) = key_or_id.parse() {
        return Ok(id);
    }
    match client.get_repository().key(key_or_id).send().await {
        Ok(repo) => Ok(repo.id),
        Err(e) if e.status() == Some(reqwest::StatusCode::NOT_FOUND) => {
            Err(AkError::NotFound(format!(
                "No repository with key '{key_or_id}'. Run `ak repo list` to see repositories."
            ))
            .into())
        }
        Err(e) => Err(sdk_err(&format!("look up repository '{key_or_id}'"), e).into()),
    }
}

/// [`resolve_repo_id`] for an optional parameter.
pub async fn resolve_optional_repo_id(
    client: &artifact_keeper_sdk::Client,
    key_or_id: Option<&str>,
) -> Result<Option<uuid::Uuid>> {
    match key_or_id {
        Some(value) => resolve_repo_id(client, value).await.map(Some),
        None => Ok(None),
    }
}

/// Turn what a user typed for an artifact into its ID: a UUID is used as it is,
/// and `<repo-key>/<path>` is looked up.
pub async fn resolve_artifact_id(
    client: &artifact_keeper_sdk::Client,
    id_or_path: &str,
) -> Result<uuid::Uuid> {
    if let Ok(id) = id_or_path.parse() {
        return Ok(id);
    }
    let Some((repo, path)) = id_or_path
        .split_once('/')
        .filter(|(r, p)| !r.is_empty() && !p.is_empty())
    else {
        return Err(AkError::Usage(format!(
            "'{id_or_path}' isn't an artifact ID or a <repo-key>/<path>"
        ))
        .into());
    };
    match client
        .get_repository_artifact_metadata()
        .key(repo)
        .path(path)
        .send()
        .await {
        Ok(artifact) => Ok(artifact.id),
        Err(e) if e.status() == Some(reqwest::StatusCode::NOT_FOUND) => {
            Err(AkError::NotFound(format!(
                "No artifact '{path}' in repository '{repo}'. Run `ak artifact list {repo}` to see artifacts."
            ))
            .into())
        }
        Err(e) => Err(sdk_err(&format!("look up artifact '{id_or_path}'"), e).into()),
    }
}

/// True when the given long option (e.g. `--password`) appears on the
/// command line itself, as opposed to being filled from an env var default.
fn flag_on_argv(flag: &str) -> bool {
    std::env::args().skip(1).any(|arg| {
        arg == flag
            || arg
                .strip_prefix(flag)
                .is_some_and(|rest| rest.starts_with('='))
    })
}

/// Return `None` for an empty secret so "just press Enter" and empty piped
/// input both mean "no secret".
fn non_empty(secret: String) -> Option<String> {
    if secret.is_empty() {
        None
    } else {
        Some(secret)
    }
}

/// Read a secret from a reader (stdin), trimming trailing newlines.
fn read_secret<R: std::io::Read>(reader: &mut R) -> Result<String> {
    let mut buf = String::new();
    reader
        .read_to_string(&mut buf)
        .map_err(|e| AkError::Local(format!("Failed to read secret from stdin: {e}")))?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_string())
}

/// Resolve a secret-valued option without requiring it on the command line.
///
/// Sources, in order of precedence:
/// 1. `from_stdin` (`--<flag>-stdin` was passed): read the secret from stdin.
/// 2. An explicit value (`--<flag> <value>` on argv, or its env-var default).
///    When the value was visibly passed on argv, a soft warning is printed to
///    stderr since command-line values leak into shell history and process
///    listings.
/// 3. With `--no-input`, resolve to `None`. Stdin is read only if asked for by (1).
/// 4. If `prompt` is `Some` and stdin is not a TTY (piped/redirected input),
///    read the secret from stdin.
/// 5. If `prompt` is `Some` and stdin is a TTY, prompt interactively with no echo.
///    Empty input means "no secret".
/// 6. Otherwise resolve to `None`.
///
/// Pass `prompt: None` for inputs that must never fall back to prompting or
/// implicit stdin reads (e.g. update commands where an omitted secret means
/// "keep the existing one").
pub fn resolve_secret(
    value: Option<String>,
    from_stdin: bool,
    flag: &str,
    prompt: Option<&str>,
    no_input: bool,
) -> Result<Option<String>> {
    if value.is_some() && flag_on_argv(flag) {
        eprintln!(
            "warning: passing {flag} on the command line exposes the secret to shell history \
             and process listings; prefer {flag}-stdin, the corresponding environment \
             variable, or the interactive prompt"
        );
    }
    let stdin_is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
    resolve_secret_from(value, from_stdin, prompt, no_input, stdin_is_tty, || {
        std::io::stdin().lock()
    })
}

/// A secret the command can't go on without. `what` is what it asked for, and
/// `how` the flags or variables that give it without a terminal.
pub fn require_secret(secret: Option<String>, what: &str, how: &str) -> Result<String> {
    secret.ok_or_else(|| {
        AkError::Usage(format!(
            "{what} wasn't given, and there's no terminal to ask on. Use {how}."
        ))
        .into()
    })
}

/// Testable core of [`resolve_secret`]; see its docs for the precedence rules.
///
/// `reader` is only invoked on the branches that actually read stdin — it must
/// NOT be acquired eagerly, because the interactive prompt also reads from
/// stdin and a held `StdinLock` would deadlock it.
fn resolve_secret_from<R: std::io::Read>(
    value: Option<String>,
    from_stdin: bool,
    prompt: Option<&str>,
    no_input: bool,
    stdin_is_tty: bool,
    reader: impl FnOnce() -> R,
) -> Result<Option<String>> {
    if from_stdin {
        return read_secret(&mut reader()).map(non_empty);
    }
    if value.is_some() {
        return Ok(value);
    }
    let Some(prompt) = prompt else {
        return Ok(None);
    };
    // --no-input comes first: it promises not to wait for input, and a stdin that's
    // open but silent would hang here. `--<flag>-stdin` is the explicit way in.
    if no_input {
        return Ok(None);
    }
    if !stdin_is_tty {
        // Piped/redirected input: take the secret from stdin so it never has
        // to appear on the command line.
        return read_secret(&mut reader()).map(non_empty);
    }
    let entered = dialoguer::Password::new()
        .with_prompt(prompt)
        .allow_empty_password(true)
        .interact()
        .prompt_diagnostic()?;
    Ok(non_empty(entered))
}

/// A prompt that failed, keeping its I/O error as the `source`, where
/// `explain_no_terminal` in `main.rs` looks for "not a terminal". dialoguer 0.12
/// stopped reporting it as a source, and `into_diagnostic` hides the error itself,
/// so a dialoguer error put straight into a report reads as a generic failure.
#[derive(Debug, thiserror::Error)]
#[error("IO error: {0}")]
struct PromptFailed(#[source] std::io::Error);

/// `into_diagnostic` for a dialoguer prompt's result. Use this rather than
/// `into_diagnostic`, or a prompt with no terminal exits 1 rather than 2.
pub trait PromptResult<T> {
    fn prompt_diagnostic(self) -> Result<T>;
}

impl<T> PromptResult<T> for dialoguer::Result<T> {
    fn prompt_diagnostic(self) -> Result<T> {
        self.map_err(|e| PromptFailed(e.into())).into_diagnostic()
    }
}

/// The error dialoguer gives for a prompt with no terminal to ask on.
pub fn is_no_terminal_io_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotConnected && e.to_string() == "not a terminal"
}

/// An error for a failed prompt, for a caller that says what it was asking for.
pub fn prompt_err(what: &str, e: dialoguer::Error) -> AkError {
    let dialoguer::Error::IO(io) = &e;
    if is_no_terminal_io_error(io) {
        AkError::NoTerminal
    } else {
        AkError::Usage(format!("{what}: {e}"))
    }
}

/// Refuse now if nothing can answer a confirmation. For a command that has to read
/// from the server to write its prompt: call this first, so that `--no-input`
/// without `--yes` sends nothing at all, and a missing terminal fails before the
/// reads rather than after.
pub fn ensure_can_confirm(prompt: &str, yes: bool, no_input: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if no_input {
        return Err(AkError::ConfirmationRefused(prompt.trim_end_matches('?').to_string()).into());
    }
    if !console::user_attended_stderr() {
        return Err(AkError::NoTerminal.into());
    }
    Ok(())
}

/// Ask before a destructive or security-decision action. Returns `true` to go ahead,
/// `false` if the user said no. `--yes` is the only way past it without a person:
/// `--no-input` turns the prompt off, and it isn't an answer, so that's an error.
pub fn confirm_action(prompt: &str, yes: bool, no_input: bool) -> Result<bool> {
    ensure_can_confirm(prompt, yes, no_input)?;
    if yes {
        return Ok(true);
    }
    let confirmed = dialoguer::Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()
        .prompt_diagnostic()?;
    if !confirmed {
        eprintln!("Cancelled.");
    }
    Ok(confirmed)
}

/// Print pagination info when there are multiple pages.
pub fn print_page_info(page: i32, total_pages: i32, total: i64, label: &str) {
    if total_pages > 1 {
        eprintln!("Page {page} of {total_pages} ({total} total {label})");
    }
}

/// Send a request over raw HTTP and return the body of a success response, for
/// what the SDK can't do: send a `null`, or keep a body its spec doesn't describe.
pub async fn raw_json_call(
    method: reqwest::Method,
    segments: &[&str],
    body: Option<&serde_json::Value>,
    action: &str,
    global: &GlobalArgs,
) -> Result<Vec<u8>> {
    raw_json_call_with_query(method, segments, &[], body, action, global)
        .await
        .map_err(|failure| match failure {
            RawFailure::Status(status, text) => {
                raw_err(&format!("Failed to {action}"), status, &text).into()
            }
            RawFailure::Other(report) => report,
        })
}

/// How a [`raw_json_call_with_query`] failed: an answer that wasn't a success, for
/// the caller to word ([`since_raw`] for a route new in a minor), or anything else.
pub enum RawFailure {
    Status(reqwest::StatusCode, String),
    Other(miette::Report),
}

/// [`raw_json_call`] with a query string, which hands back a failed answer's status
/// and body rather than an error.
pub async fn raw_json_call_with_query(
    method: reqwest::Method,
    segments: &[&str],
    query: &[(&str, String)],
    body: Option<&serde_json::Value>,
    action: &str,
    global: &GlobalArgs,
) -> std::result::Result<Vec<u8>, RawFailure> {
    let other = |e: AkError| RawFailure::Other(e.into());
    let (base_url, auth_header) =
        crate::commands::client::resolve_base_url_and_auth(global).map_err(RawFailure::Other)?;
    let mut url = reqwest::Url::parse(&base_url).map_err(|e| {
        other(AkError::ConfigError(format!(
            "Invalid instance URL {base_url}: {e}"
        )))
    })?;
    url.path_segments_mut()
        .map_err(|_| {
            other(AkError::ConfigError(format!(
                "Invalid instance URL: {base_url}"
            )))
        })?
        .pop_if_empty()
        .extend(["api", "v1"])
        .extend(segments);
    if !query.is_empty() {
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
    }

    let mut request = crate::commands::client::raw_http_client()
        .map_err(RawFailure::Other)?
        .request(method, url)
        .header(reqwest::header::AUTHORIZATION, auth_header);
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request
        .send()
        .await
        .map_err(|e| other(network_err(action, e)))?;

    let status = response.status();
    if !status.is_success() {
        let text = response.text().await.unwrap_or_default();
        return Err(RawFailure::Status(status, text));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| other(network_err(action, e)))?;
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- parse_token_scopes ----

    #[test]
    fn parse_token_scopes_splits_and_trims() {
        assert_eq!(
            parse_token_scopes("read:artifacts, write:artifacts").unwrap(),
            vec!["read:artifacts", "write:artifacts"]
        );
        assert_eq!(parse_token_scopes("*").unwrap(), vec!["*"]);
    }

    #[test]
    fn parse_token_scopes_leaves_names_to_the_server() {
        assert_eq!(parse_token_scopes("read").unwrap(), vec!["read"]);
    }

    #[test]
    fn parse_token_scopes_refuses_an_empty_entry() {
        for value in [
            "",
            " ",
            ",",
            "read:artifacts,",
            ",read:artifacts",
            "a,,b",
            "a, ,b",
        ] {
            let err = parse_token_scopes(value).unwrap_err();
            let ak = err.downcast_ref::<AkError>().expect("an AkError");
            assert!(matches!(ak, AkError::Usage(_)), "{value:?}: {ak:?}");
            assert!(err.to_string().contains("empty entry"), "{value:?}: {err}");
        }
    }

    // ---- parse_uuid ----

    #[test]
    fn parse_uuid_valid() {
        let result = parse_uuid("00000000-0000-0000-0000-000000000001", "test");
        assert!(result.is_ok());
        assert_eq!(
            result.unwrap().to_string(),
            "00000000-0000-0000-0000-000000000001"
        );
    }

    #[test]
    fn parse_uuid_valid_v4() {
        let result = parse_uuid("550e8400-e29b-41d4-a716-446655440000", "artifact");
        assert!(result.is_ok());
    }

    #[test]
    fn parse_uuid_invalid_string() {
        let result = parse_uuid("not-a-uuid", "test");
        assert!(result.is_err());
    }

    #[test]
    fn parse_uuid_empty_string() {
        let result = parse_uuid("", "test");
        assert!(result.is_err());
    }

    #[test]
    fn parse_uuid_too_short() {
        let result = parse_uuid("550e8400-e29b", "repository");
        assert!(result.is_err());
    }

    #[test]
    fn parse_uuid_no_hyphens() {
        // UUID without hyphens is valid for the uuid crate
        let result = parse_uuid("550e8400e29b41d4a716446655440000", "test");
        assert!(result.is_ok());
    }

    // ---- parse_optional_uuid ----

    #[test]
    fn parse_optional_uuid_none() {
        let result = parse_optional_uuid(None, "test");
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn parse_optional_uuid_some_valid() {
        let result = parse_optional_uuid(Some("00000000-0000-0000-0000-000000000001"), "test");
        assert!(result.is_ok());
        assert!(result.unwrap().is_some());
    }

    #[test]
    fn parse_optional_uuid_some_invalid() {
        let result = parse_optional_uuid(Some("bad"), "test");
        assert!(result.is_err());
    }

    #[test]
    fn parse_optional_uuid_some_empty() {
        let result = parse_optional_uuid(Some(""), "repository");
        assert!(result.is_err());
    }

    // ---- confirm_action ----

    #[test]
    fn confirm_action_skip_confirm() {
        let result = confirm_action("Delete?", true, false);
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[test]
    fn confirm_action_no_input_is_not_a_yes() {
        let e = confirm_action("Delete repo r?", false, true).unwrap_err();
        assert!(e.to_string().contains("Delete repo r"), "{e}");
        assert!(format!("{:?}", e).contains("--yes"), "{e:?}");
    }

    #[test]
    fn confirm_action_both_flags() {
        let result = confirm_action("Really?", true, true);
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[test]
    fn ensure_can_confirm_goes_by_the_same_rule() {
        assert!(ensure_can_confirm("Really?", true, true).is_ok());
        assert!(ensure_can_confirm("Really?", true, false).is_ok());
        let e = ensure_can_confirm("Really?", false, true).unwrap_err();
        assert!(format!("{e:?}").contains("--yes"), "{e:?}");
    }

    // ---- print_page_info ----

    #[test]
    fn print_page_info_single_page() {
        // Should not panic; does not print anything for single page
        print_page_info(1, 1, 5, "items");
    }

    #[test]
    fn print_page_info_multiple_pages() {
        // Should not panic; prints page info to stderr
        print_page_info(2, 5, 100, "artifacts");
    }

    #[test]
    fn print_page_info_first_of_many() {
        print_page_info(1, 3, 60, "scans");
    }

    #[test]
    fn print_page_info_last_page() {
        print_page_info(10, 10, 200, "results");
    }

    // ---- short_id ----

    #[test]
    fn short_id_format() {
        let id = uuid::Uuid::nil();
        assert_eq!(short_id(&id), "00000000");
    }

    // ---- sdk_err ----

    #[test]
    fn raw_err_shows_the_servers_message_and_not_its_json() {
        let err = raw_err(
            "Upload failed",
            reqwest::StatusCode::CONFLICT,
            r#"{"code":"CONFLICT","message":"Artifact is immutable"}"#,
        );
        assert_eq!(
            err.to_string(),
            "Server error: Upload failed: 409 Conflict: Artifact is immutable"
        );
    }

    #[test]
    fn sdk_err_message() {
        let err = bad_response("list keys", "connection refused");
        assert!(err.to_string().contains("Failed to list keys"));
        assert!(err.to_string().contains("connection refused"));
    }

    // ---- new_table ----

    #[test]
    fn new_table_has_headers() {
        let table = new_table(vec!["A", "B", "C"]);
        let s = table.to_string();
        assert!(s.contains("A"));
        assert!(s.contains("B"));
        assert!(s.contains("C"));
    }

    // ---- resolve_secret_from ----

    fn cursor(s: &str) -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new(s.as_bytes().to_vec())
    }

    #[test]
    fn secret_from_stdin_flag_reads_and_trims() {
        let mut input = cursor("s3cr3t\n");
        let got =
            resolve_secret_from(None, true, Some("Secret"), false, true, || &mut input).unwrap();
        assert_eq!(got.as_deref(), Some("s3cr3t"));
    }

    #[test]
    fn secret_from_stdin_flag_trims_crlf() {
        let mut input = cursor("s3cr3t\r\n");
        let got =
            resolve_secret_from(None, true, Some("Secret"), false, true, || &mut input).unwrap();
        assert_eq!(got.as_deref(), Some("s3cr3t"));
    }

    #[test]
    fn secret_from_stdin_flag_wins_over_value() {
        let mut input = cursor("from-stdin\n");
        let got = resolve_secret_from(
            Some("from-flag".into()),
            true,
            Some("Secret"),
            false,
            true,
            || &mut input,
        )
        .unwrap();
        assert_eq!(got.as_deref(), Some("from-stdin"));
    }

    #[test]
    fn secret_from_stdin_flag_empty_means_none() {
        let mut input = cursor("\n");
        let got =
            resolve_secret_from(None, true, Some("Secret"), false, true, || &mut input).unwrap();
        assert_eq!(got, None);
    }

    #[test]
    fn secret_explicit_value_used_verbatim() {
        let mut input = cursor("ignored");
        let got = resolve_secret_from(
            Some("from-flag".into()),
            false,
            Some("Secret"),
            true,
            false,
            || &mut input,
        )
        .unwrap();
        assert_eq!(got.as_deref(), Some("from-flag"));
        // Nothing was consumed from stdin.
        assert_eq!(input.position(), 0);
    }

    #[test]
    fn secret_piped_stdin_read_when_omitted() {
        let mut input = cursor("piped-secret\n");
        let got =
            resolve_secret_from(None, false, Some("Secret"), false, false, || &mut input).unwrap();
        assert_eq!(got.as_deref(), Some("piped-secret"));
    }

    #[test]
    fn secret_piped_stdin_empty_means_none() {
        let mut input = cursor("");
        let got =
            resolve_secret_from(None, false, Some("Secret"), true, false, || &mut input).unwrap();
        assert_eq!(got, None);
    }

    #[test]
    fn secret_no_input_on_tty_means_none() {
        let mut input = cursor("should-not-be-read");
        let got =
            resolve_secret_from(None, false, Some("Secret"), true, true, || &mut input).unwrap();
        assert_eq!(got, None);
        assert_eq!(input.position(), 0);
    }

    #[test]
    fn secret_without_prompt_never_reads_stdin() {
        // prompt: None = update-style flows; omitted secret stays omitted even
        // when stdin is piped.
        let mut input = cursor("should-not-be-read");
        let got = resolve_secret_from(None, false, None, false, false, || &mut input).unwrap();
        assert_eq!(got, None);
        assert_eq!(input.position(), 0);
    }

    // ---- version guards ----

    /// A configured instance whose `/health` reports `version`.
    async fn server_on(version: &str) -> (wiremock::MockServer, tempfile::TempDir) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, tmp) = crate::test_utils::mock_setup().await;
        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "version": version })),
            )
            .mount(&server)
            .await;
        (server, tmp)
    }

    #[tokio::test]
    async fn refuse_flags_before_names_the_minor_it_needs() {
        let (_server, tmp) = server_on("1.11.14").await;
        let _guard = crate::test_utils::setup_env(&tmp);
        let global = crate::test_utils::test_global(OutputFormat::Quiet);

        let err = refuse_flags_before(&["--new"], (1, 12), &global)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("--new needs a server on 1.12 or newer"),
            "{err}"
        );
        assert!(err.contains("This one is 1.11.14"), "{err}");
        assert!(
            refuse_flags_before(&["--old"], (1, 11), &global)
                .await
                .is_ok()
        );
        assert!(refuse_flags_before(&[], (1, 12), &global).await.is_ok());
        assert_eq!(
            server_older_than((1, 12), &global).await.as_deref(),
            Some("1.11.14")
        );
        assert_eq!(server_older_than((1, 11), &global).await, None);
        crate::test_utils::teardown_env();
    }

    #[tokio::test]
    async fn refuse_flags_before_release_compares_the_patch() {
        for (version, refused) in [
            ("1.11.14", true),
            ("1.12.0", true),
            ("1.12.3", true),
            ("v1.12.3", true),
            ("1.12.4", false),
            ("1.12.4-rc.1", false),
            ("1.12.10", false),
            ("1.13.0", false),
            ("2.0.0", false),
        ] {
            let (_server, tmp) = server_on(version).await;
            let _guard = crate::test_utils::setup_env(&tmp);
            let global = crate::test_utils::test_global(OutputFormat::Quiet);

            let result = refuse_flags_before_release(&["--new"], (1, 12, 4), &global).await;
            assert_eq!(result.is_err(), refused, "{version}: {result:?}");
            if let Err(err) = result {
                let err = err.to_string();
                assert!(
                    err.contains("--new needs a server on 1.12.4 or newer"),
                    "{err}"
                );
                assert!(err.contains(&format!("This one is {version}")), "{err}");
                assert!(err.contains("Nothing was changed"), "{err}");
            }
            assert!(
                refuse_flags_before_release(&[], (1, 12, 4), &global)
                    .await
                    .is_ok()
            );
            crate::test_utils::teardown_env();
        }
    }

    /// The minor guard still lets every patch of its minor through, 1.12.0 included.
    #[tokio::test]
    async fn refuse_flags_before_ignores_the_patch() {
        let (_server, tmp) = server_on("1.12.0").await;
        let _guard = crate::test_utils::setup_env(&tmp);
        let global = crate::test_utils::test_global(OutputFormat::Quiet);
        assert!(
            refuse_flags_before(&["--new"], (1, 12), &global)
                .await
                .is_ok()
        );
        crate::test_utils::teardown_env();
    }

    #[test]
    fn needs_newer_names_the_command_and_both_versions() {
        let err = needs_newer((1, 12), "mcp list", "1.11.14").to_string();
        assert!(
            err.contains("`ak mcp list` needs a server on 1.12 or newer. This one is 1.11.14."),
            "{err}"
        );
    }
}
