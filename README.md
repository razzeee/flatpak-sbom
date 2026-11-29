# flatpak-sbom

`flatpak-sbom` creates a software bill of materials (SBOM) for a Flatpak app
and its runtime. By default, it reads the manifests on Flathub without
installing the app. It can also inspect the files that ship with the app and
check the packages it identifies for known vulnerabilities.

## Install

On Linux, download the archive for your architecture (`x86_64` or `aarch64`)
and `SHA256SUMS` from the [GitHub releases](https://github.com/razzeee/flatpak-sbom/releases).
The binaries require glibc 2.39 or newer. Run the following command in the
download directory before extracting the binary and placing it on your `PATH`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

To install from a source checkout instead, run `cargo install --path . --locked`.

Install `ostree` to read from a remote repository. For local installations,
you need `flatpak`. Install Syft to inspect package files and Grype to check
for vulnerabilities. The `coverage` and `report` commands only read JSON files
and need no external tools.

## Create your first inventory

This example reads the published manifests for GNOME Calculator and its runtime,
writes a CycloneDX 1.7 JSON file, then shows what the inventory covers:

```sh
flatpak-sbom generate app/org.gnome.Calculator/x86_64/stable
flatpak-sbom coverage org.gnome.Calculator.cdx.json
```

To use another app, replace the ref with `app/APP_ID/ARCH/BRANCH`. The default
output file is `<app-id>.cdx.json`. Use `--output FILE` to choose a path or
`--output -` to print the SBOM to standard output.

The inventory records the sources each manifest declares, with URLs, checksums
and versions where available. `coverage` shows which records have a package
identity and which lack enough information to match against advisories. It
counts records separately for the app and the runtime. A source declaration
does not prove that the app ships the package.

## Inspect the files that ship

Add `--content-scanner syft` to `generate` or `scan` to look for packages in
the app and runtime files. For example, to inspect a local installation of
Calculator, including the extensions Flatpak enables on this host:

```sh
flatpak-sbom generate app/org.gnome.Calculator/x86_64/stable \
  --installed --content-scanner syft --active-extensions \
  --output calculator-installed.cdx.json
```

Choose the input that matches your question:

| Input | What the tool reads |
| --- | --- |
| Flathub (default), or `--repo URL` | The app and runtime must both publish JSON manifests in the repository. The tool reads each ref at a fixed commit. The runtime is the current one on the selected branch and may differ from the runtime used to build the app. |
| `--installed` | The selected app and runtime deployments on this machine. A content scan includes installed extra-data files and excludes user data. |

A remote content scan downloads the file trees into temporary directories.
The downloads can be large. The tool relies on HTTPS for remote authenticity
and does not verify OSTree GPG signatures.

Two kinds of content need an explicit choice:

- **Extensions.** A declared extension point names content that Flatpak can
  mount. To inspect a particular extension, pass `--extension runtime/ID/ARCH/BRANCH`
  with `--content-scanner syft`. Choose a ref that matches the app or runtime
  declaration. Repeat the option for more than one extension. Findings identify
  the extension separately. For an installed app, `--active-extensions` asks
  Flatpak which extensions it enables on this host.
- **Extra data.** Some apps fetch a separate payload at install time. For a
  remote content scan, add `--acquire-extra-data` to download the declared
  payload and check its SHA-256 and size. The tool inspects supported archives
  without running installation scripts. The archive can differ from the files
  those scripts install.

The SBOM keeps manifest records separate from packages found in files, so you
can see the evidence for each. Even a full download can miss dependencies
compiled into binaries or bundled without package metadata. See the
[security coverage notes](SECURITY-COVERAGE.md) for measured results and known gaps.

## Check for known vulnerabilities

`scan` takes an app ref and builds the inventory before running Grype. This
example checks the files from Flathub and saves the findings. The report shows
which findings belong to the app and which belong to its runtime:

```sh
flatpak-sbom scan app/org.gnome.Calculator/x86_64/stable \
  --content-scanner syft > findings.json
flatpak-sbom report findings.json
```

Grype needs network access for its first database download. Run `grype db update`
to prepare it before a batch job. A zero exit status means the scan finished,
even when Grype found vulnerabilities. Read the report for affected versions,
fixes and advisory links. The JSON report also includes inventory gaps, even
when no advisories match.

For more ways to match advisories, add these options to `scan`:

| Option | What it matches |
| --- | --- |
| `--cpe-mapping` | Uses a [bundled index](data/README.md) to map a source repository and release to a Common Platform Enumeration (CPE) identifier that Grype can use. Ambiguous mappings remain in the coverage report for review. |
| `--osv-packages` | Sends supported package identities and release versions to the OSV vulnerability database. The report lists identities it skipped. |
| `--osv-commits` | Sends full Git commit hashes from the manifests to OSV. A match identifies an advisory for the declared source. Check whether the affected code ships with the app. |

Both OSV options require network access and JSON output, the default format.
You can use them together. Grype and OSV can report the same vulnerability,
so adding their counts can count a finding twice.

## Development

Install `ostree` for the integration tests. They create a local repository and
exercise the same reads used for a remote app.

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
```

To run the acceptance suite, install a C compiler (`cc`) for the native test
fixtures, then run:

```sh
python3 -m venv .venv
.venv/bin/pip install jsonschema==4.26.0
cargo build --locked
.venv/bin/python tests/acceptance.py
```

The scanner checks use Syft 1.55.0 and Grype 0.121.0:

```sh
grype db update
TEST_SYFT=1 TEST_GRYPE=1 GRYPE_DB_AUTO_UPDATE=false .venv/bin/python tests/acceptance.py
```

Set `TEST_FLATHUB=1` to test live manifests. Add `TEST_FLATHUB_CONTENT=1` and
`ACCEPTANCE_TIMEOUT=600` to test full content downloads. See the
[release checks and results](READINESS.md) for what the suite verifies.

## License

`flatpak-sbom` uses the [GPL-3.0-or-later license](LICENSE). The bundled
SCANOSS mapping has its own [MIT license](data/purl2cpe.LICENSE).
