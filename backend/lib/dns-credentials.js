import fs from "node:fs";

/**
 * DNS provider credentials: validation before certbot reads the file, and redaction of
 * credential values from certbot output and from certbot's own log file.
 */

/**
 * The values in a DNS credentials file ("key = value" lines), for redacting from certbot output.
 *
 * @param   {String} [credentials]
 * @returns {String[]}
 */
export const credentialValues = (credentials) =>
	`${credentials || ""}`
		.split("\n")
		.map((line) => line.trim())
		.filter((line) => line !== "" && !line.startsWith("#") && !line.startsWith(";"))
		.map((line) => line.replace(/^[^=:]*[=:]/, "").trim())
		.filter((value) => value.length >= 4);

/**
 * Replaces every occurrence of each secret in text with [REDACTED].
 *
 * @param   {String}   text
 * @param   {String[]} [secrets]
 * @returns {String}
 */
const redactSecrets = (text, secrets = []) => {
	let out = `${text || ""}`;
	for (const secret of [...secrets].filter(Boolean).sort((a, b) => b.length - a.length)) {
		out = out.split(secret).join("[REDACTED]");
	}
	return out;
};

/**
 * Removes anything that could be a secret from certbot output before it leaves the server.
 * DNS plugins can echo provider errors verbatim, including request URLs that carry API keys in
 * the query string (e.g. "401 Client Error ... for url: https://...?token=..."), so this strips
 * the given credential values, URL query strings and userinfo, and key=value pairs whose name
 * looks secret. A closing quote before the separator only counts as a quoted key when the key
 * itself opened with the same quote, so a path like ".../credentials-46': Invalid" keeps its
 * message instead of being redacted.
 *
 * @param   {String}   text
 * @param   {String[]} [secrets]
 * @returns {String}
 */
export const redactCertbotOutput = (text, secrets = []) =>
	redactSecrets(text, secrets)
		.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [REDACTED]")
		.replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^/\s@]*@/gi, "$1[REDACTED]@")
		.replace(/(\b[a-z][a-z0-9+.-]*:\/\/[^\s?#]*)\?[^\s#]*/gi, "$1?[REDACTED]")
		.replace(
			/(["']?)(\b[\w-]*(?:token|key|secret|password|passwd|pass|auth|credential|signature|sig)[\w-]*)\1(\s*[=:]\s*)(["']?)[^\s"'&,;]+/gi,
			"$1$2$1$3$4[REDACTED]",
		);

// Providers whose credentials file is not configobj INI syntax: certbot-dns-google reads a
// JSON service account key file.
const JSON_CREDENTIAL_PROVIDERS = new Set(["google"]);

const SECTION_LINE = /^\[{1,2}\s*[^[\]]+\s*\]{1,2}(\s*#.*)?$/;
const TRIPLE_QUOTES = ['"""', "'''"];

/**
 * Checks DNS provider credentials text before certbot reads it.
 *
 * certbot's configobj parser logs the whole offending line when it fails
 * ("Invalid line ('<token>')") to /data/logs/letsencrypt.log, so malformed credentials have to
 * be rejected here without echoing the line. configobj accepts blank lines, # comments,
 * [section] headers, "key = value" lines and triple-quoted multiline values; anything else
 * fails to parse. The google provider's file is JSON instead and is parsed as such.
 *
 * @param   {String} [credentials]
 * @param   {String} [dnsProvider]
 * @returns {String|null}  An error message, or null when the credentials look valid
 */
export const validateDnsCredentials = (credentials, dnsProvider) => {
	if (typeof credentials !== "string" || credentials.trim() === "") {
		return null;
	}

	if (JSON_CREDENTIAL_PROVIDERS.has(dnsProvider)) {
		try {
			const parsed = JSON.parse(credentials);
			if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
				return null;
			}
		} catch {
			// Fall through to the generic message: the parser error can quote the content.
		}
		return "Invalid DNS provider credentials: expected a JSON service account key object.";
	}

	const lines = credentials.split(/\r?\n/);
	let multilineDelimiter = null;
	for (let index = 0; index < lines.length; index++) {
		const raw = lines[index];
		if (multilineDelimiter) {
			if (raw.includes(multilineDelimiter)) {
				multilineDelimiter = null;
			}
			continue;
		}
		const line = raw.trim();
		if (line === "" || line.startsWith("#") || SECTION_LINE.test(line)) {
			continue;
		}
		const equals = line.indexOf("=");
		if (equals > 0 && line.slice(0, equals).trim() !== "") {
			for (const delimiter of TRIPLE_QUOTES) {
				const first = line.indexOf(delimiter);
				if (first !== -1 && line.indexOf(delimiter, first + delimiter.length) === -1) {
					multilineDelimiter = delimiter;
					break;
				}
			}
			continue;
		}
		return `Invalid DNS provider credentials on line ${index + 1}: each line must be a "key = value" pair, a [section] header, or a comment starting with #.`;
	}
	return null;
};

/**
 * Replaces credential values in certbot's own log file with [REDACTED].
 *
 * certbot writes its debug log to /data/logs/letsencrypt.log, which the Logs page serves, so a
 * plugin error that echoes a credential would leak it there too. Best effort: a missing or
 * unwritable log never fails the certificate operation.
 *
 * @param   {String}  logPath
 * @param   {String} [credentials]
 * @returns {Promise<void>}
 */
export const scrubCertbotLog = async (logPath, credentials) => {
	const secrets = credentialValues(credentials);
	if (!logPath || secrets.length === 0) {
		return;
	}

	let content;
	try {
		content = await fs.promises.readFile(logPath, "utf8");
	} catch {
		return;
	}

	const redacted = redactSecrets(content, secrets);
	if (redacted === content) {
		return;
	}

	try {
		await fs.promises.writeFile(logPath, redacted);
	} catch {
		// Best effort: a failed scrub must not turn a certificate operation into an error.
	}
};
