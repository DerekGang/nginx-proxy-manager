/**
 * Regression tests for DNS challenge credentials: malformed credentials must never reach
 * certbot (whose configobj parser logs the raw line to /data/logs/letsencrypt.log), and
 * redaction must scrub credential values without masking the rest of certbot's message.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
	credentialValues,
	redactCertbotOutput,
	scrubCertbotLog,
	validateDnsCredentials,
} from "../lib/dns-credentials.js";

describe("validateDnsCredentials", () => {
	it("accepts key = value lines, comments, blanks and sections", () => {
		const credentials = [
			"# Cloudflare API token",
			"",
			"dns_cloudflare_api_token = 0123456789abcdef",
			"  dns_cloudflare_email = user@example.com",
		].join("\n");
		assert.equal(validateDnsCredentials(credentials, "cloudflare"), null);
	});

	it("accepts the [section] header the route53 plugin uses", () => {
		const credentials = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE";
		assert.equal(validateDnsCredentials(credentials, "route53"), null);
	});

	it("accepts triple-quoted multiline values", () => {
		assert.equal(validateDnsCredentials('dns_x = """line 1\nline 2"""\n', "x"), null);
		assert.equal(validateDnsCredentials("dns_x = '''line 1\nline 2'''\n", "x"), null);
	});

	it("rejects a bare token line and names the line without echoing its value", () => {
		const credentials = "Cloudflare API token\nFAKE-npm-leak-test-7f3c9a1e2b4d";
		const message = validateDnsCredentials(credentials, "cloudflare");
		assert.match(message, /line 1/);
		assert.equal(message.includes("FAKE-npm-leak-test"), false);
		assert.equal(message.includes("Cloudflare API token"), false);
	});

	it("rejects the other lines configobj refuses", () => {
		for (const bad of ["= value", "; comment", "key: value"]) {
			assert.match(validateDnsCredentials(bad, "cloudflare"), /line 1/);
		}
		const message = validateDnsCredentials("# ok\nbare-token-value", "cloudflare");
		assert.match(message, /line 2/);
		assert.equal(message.includes("bare-token-value"), false);
	});

	it("does not reject blank or missing credentials", () => {
		assert.equal(validateDnsCredentials("", "cloudflare"), null);
		assert.equal(validateDnsCredentials("   \n", "cloudflare"), null);
		assert.equal(validateDnsCredentials(undefined, "cloudflare"), null);
	});

	it("validates the google JSON service account file without echoing it", () => {
		assert.equal(validateDnsCredentials('{"type":"service_account"}', "google"), null);
		const message = validateDnsCredentials('{ "type": "service_account", "private_key": "SECRET" ', "google");
		assert.ok(message);
		assert.equal(message.includes("SECRET"), false);
		assert.match(validateDnsCredentials("[]", "google"), /JSON/);
	});
});

describe("credentialValues", () => {
	it("extracts the values after key = and ignores comments and blanks", () => {
		const credentials = "# Cloudflare API token\n\n  dns_cloudflare_api_token = token1234  \ndns_x =";
		assert.deepEqual(credentialValues(credentials), ["token1234"]);
	});
});

describe("redactCertbotOutput", () => {
	it("keeps 'Invalid line' readable while redacting the credential value", () => {
		const stderr =
			"Error parsing credentials configuration '/etc/letsencrypt/credentials/credentials-46': Invalid line ('FAKE-npm-leak-test-7f3c9a1e2b4d') (matched as neither section nor keyword) at line 2.";
		const secrets = credentialValues("Cloudflare API token\nFAKE-npm-leak-test-7f3c9a1e2b4d");
		assert.equal(
			redactCertbotOutput(stderr, secrets),
			"Error parsing credentials configuration '/etc/letsencrypt/credentials/credentials-46': Invalid line ('[REDACTED]') (matched as neither section nor keyword) at line 2.",
		);
	});

	it("does not treat a quote before a colon as a key/value separator", () => {
		assert.equal(
			redactCertbotOutput("configuration '/etc/letsencrypt/credentials/credentials-46': Invalid line"),
			"configuration '/etc/letsencrypt/credentials/credentials-46': Invalid line",
		);
	});

	it("still redacts key=value, JSON, URLs and auth headers", () => {
		const text = [
			"dns_cloudflare_api_token=abc123",
			'"api_key": "secretvalue"',
			"https://api.example.com/v1?token=querysecret&x=1",
			"https://user:pass123@api.example.com/v1",
			"Authorization: Bearer bearer-token-123",
		].join("\n");
		const output = redactCertbotOutput(text);
		assert.equal(output.includes("abc123"), false);
		assert.equal(output.includes("secretvalue"), false);
		assert.equal(output.includes("querysecret"), false);
		assert.equal(output.includes("pass123"), false);
		assert.equal(output.includes("bearer-token-123"), false);
		assert.match(output, /dns_cloudflare_api_token=\[REDACTED\]/);
		assert.match(output, /"api_key": "\[REDACTED\]"/);
	});
});

describe("scrubCertbotLog", () => {
	it("redacts credential values from an existing log file and keeps other lines", async () => {
		const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "dns-credentials-"));
		const logPath = path.join(dir, "letsencrypt.log");
		const credentials = "# Cloudflare\ndns_cloudflare_api_token = SUPERSECRETTOKEN";
		await fs.promises.writeFile(
			logPath,
			[
				"2026-12-28 10:00:00,000:DEBUG:certbot._internal.log:Saving debug log to /data/logs/letsencrypt.log",
				"2026-12-28 10:00:01,000:DEBUG:certbot.plugins.dns_common:Error parsing credentials configuration: Invalid line ('SUPERSECRETTOKEN') at line 2",
			].join("\n"),
		);
		try {
			await scrubCertbotLog(logPath, credentials);
			const content = await fs.promises.readFile(logPath, "utf8");
			assert.equal(content.includes("SUPERSECRETTOKEN"), false);
			assert.match(content, /Invalid line \('\[REDACTED\]'\) at line 2/);
			assert.match(content, /Saving debug log to \/data\/logs\/letsencrypt\.log/);
		} finally {
			await fs.promises.rm(dir, { recursive: true, force: true });
		}
	});

	it("is a no-op when the log is missing or there are no credentials", async () => {
		await scrubCertbotLog("/nonexistent/letsencrypt.log", "dns_x = value1234");
		await scrubCertbotLog("/nonexistent/letsencrypt.log", "");
	});
});
