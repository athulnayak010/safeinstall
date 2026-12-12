import os
import re
import shutil
import subprocess
import sys
from urllib.parse import quote

import requests
from packaging.version import Version

OSV_URL = "https://api.osv.dev/v1/query"

MANAGERS = {
    "PyPI": "pip",
    "npm": "npm",
    "Maven": "pom.xml",
}

PROJECT_FILES = {
    "PyPI": ["requirements.txt", "pyproject.toml", "setup.py", "Pipfile"],
    "npm": ["package.json"],
    "Maven": ["pom.xml"],
}

SAFE_TEXT = re.compile(r"^[A-Za-z0-9@._:/+\-]+$")


def is_safe_text(text):
    if text.startswith("-"):
        return False
    return SAFE_TEXT.match(text) is not None


def ask(question):
    try:
        return input(question).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("")
        return "n"


def fetch_json(url, params=None):
    try:
        response = requests.get(url, params=params, timeout=10)
        if response.status_code != 200:
            return None
        return response.json()
    except Exception:
        return None


# ---------- finding the package and its latest version ----------

def latest_version(ecosystem, package):
    if ecosystem == "PyPI":
        data = fetch_json("https://pypi.org/pypi/" + quote(package) + "/json")
        if data:
            return data.get("info", {}).get("version")

    elif ecosystem == "npm":
        data = fetch_json("https://registry.npmjs.org/" + quote(package, safe="@") + "/latest")
        if data:
            return data.get("version")

    elif ecosystem == "Maven":
        if ":" in package:
            group, artifact = package.split(":", 1)
            url = "https://repo1.maven.org/maven2/" + group.replace(".", "/") + "/" + artifact + "/maven-metadata.xml"
            try:
                response = requests.get(url, timeout=10)
            except Exception:
                return None
            if response.status_code != 200:
                return None
            text = response.text
            unstable = ["snapshot", "alpha", "beta", "-rc", ".rc", "-m", "preview"]
            versions = re.findall(r"<version>([^<]+)</version>", text)
            stable = [v for v in versions if not any(w in v.lower() for w in unstable)]
            release = re.search(r"<release>([^<]+)</release>", text)
            if release and not any(w in release.group(1).lower() for w in unstable):
                return release.group(1).strip()
            if len(stable) > 0:
                return stable[-1].strip()

    return None


def search_maven(artifact):
    data = fetch_json("https://search.maven.org/solrsearch/select",
                      {"q": 'a:"' + artifact + '"', "rows": 10, "wt": "json"})
    if not data:
        return []
    docs = data.get("response", {}).get("docs", [])
    docs = [d for d in docs if d.get("a", "").lower() == artifact.lower()]
    docs.sort(key=lambda d: d.get("versionCount", 0), reverse=True)
    return [("Maven", d["g"] + ":" + d["a"], d.get("latestVersion")) for d in docs[:3]]


def find_candidates(name):
    if ":" in name:
        return [("Maven", name, latest_version("Maven", name))]

    if name.startswith("@") and "/" in name:
        return [("npm", name, latest_version("npm", name))]

    candidates = []
    for ecosystem in ["PyPI", "npm"]:
        latest = latest_version(ecosystem, name)
        if latest is not None:
            candidates.append((ecosystem, name, latest))

    if os.path.isfile("pom.xml") or len(candidates) == 0:
        candidates.extend(search_maven(name))

    return candidates


def project_ecosystems():
    found = []
    try:
        files = os.listdir(".")
    except Exception:
        files = []
    for ecosystem, names in PROJECT_FILES.items():
        if any(n in files for n in names):
            found.append(ecosystem)
    return found


def choose_candidate(name, candidates):
    if len(candidates) == 1:
        return candidates[0]
    print("'" + name + "' exists in several ecosystems:")
    for number, c in enumerate(candidates, start=1):
        print("  " + str(number) + " - " + c[0] + ": " + c[1] + " (latest " + str(c[2]) + ")")
    answer = ask("Which one do you want? Type its number, or n to cancel: ")
    try:
        index = int(answer) - 1
        if 0 <= index < len(candidates):
            return candidates[index]
    except ValueError:
        pass
    return None


def parse_target(args):
    name = args[0]
    version = args[1] if len(args) > 1 else None

    if "==" in name:
        name, version = name.split("==", 1)
    elif name.count(":") == 2:
        name, version = name.rsplit(":", 1)
    elif name.rfind("@") > 0:
        name, version = name.rsplit("@", 1)

    if version:
        version = version.lstrip("^~")
    return name, version


# ---------- checking OSV ----------

def get_vulns(ecosystem, package, version):
    data = {
        "package": {"name": package, "ecosystem": ecosystem},
        "version": version
    }
    vulns = []
    try:
        while True:
            response = requests.post(OSV_URL, json=data, timeout=15)
            if response.status_code != 200:
                return None
            result = response.json()
            vulns.extend(result.get("vulns", []))
            token = result.get("next_page_token")
            if not token:
                break
            data["page_token"] = token
        return vulns
    except Exception:
        return None


def affected_for(v, ecosystem, package):
    matches = []
    for a in v.get("affected", []):
        pkg = a.get("package", {})
        same_eco = pkg.get("ecosystem", "").split(":")[0] == ecosystem
        same_name = pkg.get("name", "").lower() == package.lower()
        if same_eco and same_name:
            matches.append(a)
    if len(matches) == 0:
        return v.get("affected", [])
    return matches


def find_safe_version(vulns, version, ecosystem, package):
    fixed_versions = []
    for v in vulns:
        for a in affected_for(v, ecosystem, package):
            for r in a.get("ranges", []):
                if r.get("type") == "GIT":
                    continue
                for event in r.get("events", []):
                    if "fixed" in event:
                        try:
                            if Version(event["fixed"]) > Version(version):
                                fixed_versions.append(Version(event["fixed"]))
                        except Exception:
                            pass
    if len(fixed_versions) > 0:
        return max(fixed_versions)
    return None


def describe_ranges(v, ecosystem, package):
    parts = []
    for a in affected_for(v, ecosystem, package):
        for r in a.get("ranges", []):
            if r.get("type") == "GIT":
                continue
            start = None
            for event in r.get("events", []):
                if "introduced" in event:
                    start = event["introduced"]
                elif "fixed" in event:
                    parts.append(str(start or "0") + " up to (not including) " + event["fixed"])
                    start = None
            if start is not None:
                parts.append(str(start) + " and later (no fix listed)")
    return parts[:3]


def print_vulns(ecosystem, package, vulns):
    print("")
    print("=== WARNING:", len(vulns), "known vulnerabilities ===")
    for v in vulns[:10]:
        vuln_id = v.get("id", "unknown")
        summary = v.get("summary") or v.get("details") or "No description available"
        summary = summary.strip().replace("\n", " ")[:150]
        print("")
        print("-", vuln_id, "-", summary)
        aliases = v.get("aliases", [])
        if aliases:
            print("    Also known as:", ", ".join(aliases[:3]))
        severity = v.get("database_specific", {}).get("severity")
        if severity:
            print("    Severity:", severity)
        for text in describe_ranges(v, ecosystem, package):
            print("    Affected versions:", text)
        print("    More info: https://osv.dev/" + vuln_id)
    if len(vulns) > 10:
        print("")
        print("...and", len(vulns) - 10, "more. See https://osv.dev")


# ---------- installing ----------

def install_maven(package, version):
    if ":" not in package:
        print("Maven packages need the form group:artifact")
        return False

    group_id, artifact_id = package.split(":", 1)
    block = (
        "    <dependency>\n"
        "      <groupId>" + group_id + "</groupId>\n"
        "      <artifactId>" + artifact_id + "</artifactId>\n"
        "      <version>" + version + "</version>\n"
        "    </dependency>\n"
    )

    if not os.path.isfile("pom.xml"):
        print("No pom.xml found in this folder.")
        print("Add this block inside <dependencies> in your pom.xml:")
        print(block)
        return False

    with open("pom.xml", "r", encoding="utf-8") as f:
        text = f.read()

    if "<artifactId>" + artifact_id + "</artifactId>" in text:
        print(artifact_id, "is already in pom.xml.")
        print("Change its version by hand to", version)
        return False

    position = text.rfind("</dependencies>")
    if position == -1:
        print("Could not find <dependencies> in pom.xml.")
        print("Add this block yourself:")
        print(block)
        return False

    shutil.copyfile("pom.xml", "pom.xml.bak")
    line_start = text.rfind("\n", 0, position) + 1
    new_text = text[:line_start] + block + text[line_start:]
    with open("pom.xml", "w", encoding="utf-8") as f:
        f.write(new_text)

    print("Added the dependency to pom.xml (backup saved as pom.xml.bak).")
    print("Now build your project to download it, for example: mvn install")
    return True


def run_install(ecosystem, package, version):
    version = str(version)

    if not is_safe_text(package) or not is_safe_text(version):
        print("The package name or version has unusual characters. Not installing.")
        return False

    if ecosystem == "Maven":
        return install_maven(package, version)

    if ecosystem == "PyPI":
        command = [sys.executable, "-m", "pip", "install", package + "==" + version]

    elif ecosystem == "npm":
        npm = shutil.which("npm")
        if npm is None:
            print("npm was not found on this computer. Install Node.js first.")
            return False
        command = [npm, "install", package + "@" + version]

    else:
        print("No install logic for", ecosystem)
        return False

    print("Running:", " ".join(command))
    result = subprocess.run(command)
    return result.returncode == 0


def install_and_report(ecosystem, package, version):
    if run_install(ecosystem, package, version):
        print("Done. Test your project after installing.")
    else:
        print("The install did not finish. Read the messages above.")


# ---------- main ----------

def main():
    args = sys.argv[1:]

    if len(args) < 2 or args[0].lower() != "install":
        print("Usage: safeinstall install <package> [version]")
        print("Examples:")
        print("  safeinstall install flask")
        print("  safeinstall install flask==0.12")
        print("  safeinstall install axios@0.21.1")
        print("  safeinstall install org.apache.logging.log4j:log4j-core:2.14.1")
        sys.exit(1)

    name, version = parse_target(args[1:])

    if not is_safe_text(name) or (version and not is_safe_text(version)):
        print("The package name or version has unusual characters. Stopping.")
        sys.exit(1)

    print("Looking up", name, "...")
    candidates = find_candidates(name)
    typed = args[1]
    if "==" in typed:
        wanted = "PyPI"
    elif typed.rfind("@") > 0:
        wanted = "npm"
    else:
        wanted = None
    if wanted is not None:
        narrowed = [c for c in candidates if c[0] == wanted]
        if len(narrowed) > 0:
            candidates = narrowed

    if len(candidates) == 0:
        print("Could not find '" + name + "' on PyPI, npm or Maven Central.")
        print("Check the spelling and your internet connection.")
        sys.exit(1)

    chosen = choose_candidate(name, candidates)
    if chosen is None:
        print("Cancelled. Nothing was installed.")
        return

    ecosystem, package, latest = chosen

    if version is None:
        if latest is None:
            print("Could not find the latest version. Please give one, for example: " + name + "==1.0")
            sys.exit(1)
        version = latest
        print("No version given. Latest version is", version)

    print("")
    print("Ecosystem:", ecosystem, "(installs with " + MANAGERS[ecosystem] + ")")
    print("Package:  ", package)
    print("Version:  ", version)
    print("Checking OSV...")

    vulns = get_vulns(ecosystem, package, version)

    if vulns is None:
        print("Could not reach OSV, so the security check was skipped.")
        if ask("Install anyway? (y/n): ") == "y":
            install_and_report(ecosystem, package, version)
        else:
            print("Cancelled. Nothing was installed.")
        return

    if len(vulns) == 0:
        print("")
        print("No known vulnerabilities found for", package, version)
        print("(OSV only knows published problems.)")
        if ask("Continue with installation? (y/n): ") == "y":
            install_and_report(ecosystem, package, version)
        else:
            print("Cancelled. Nothing was installed.")
        return

    print_vulns(ecosystem, package, vulns)

    safe = find_safe_version(vulns, version, ecosystem, package)

    if safe is None:
        print("")
        print("No fixed version found yet.")
        if ask("Install " + version + " anyway? (y/n): ") == "y":
            install_and_report(ecosystem, package, version)
        else:
            print("Cancelled. Nothing was installed.")
        return

    safe_text = str(safe)
    print("")
    print("Safe version found:", safe_text)
    still = get_vulns(ecosystem, package, safe_text)
    if still is None:
        print("(Could not verify the safe version.)")
    elif len(still) == 0:
        print("OSV knows of no problems in", safe_text)
    else:
        print("Note:", safe_text, "still has", len(still), "known issue(s).")

    answer = ask("Install [s] safe version " + safe_text + "   [y] " + version + " anyway   [n] cancel: ")
    if answer == "s":
        install_and_report(ecosystem, package, safe_text)
    elif answer == "y":
        install_and_report(ecosystem, package, version)
    else:
        print("Cancelled. Nothing was installed.")


if __name__ == "__main__":
    main()