import json
import requests
import hashlib
import os
import subprocess
import sys
from packaging import version
from urllib.parse import urljoin
import re
import urllib3
import tarfile
import tempfile
import urllib.request
import shutil


def load_cve_database(path="files/cve_database.json"):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def find_cves_for_version(product, detected_versions, cve_database):
    if not detected_versions:
        return []

    start_ver = version.parse(detected_versions[0])
    end_ver = version.parse(detected_versions[-1])
    cves_found = []

    for cve_id, ranges in cve_database.get(product, {}).items():
        for r in ranges:
            range_start = version.parse(r[0])
            range_end = version.parse(r[1])
            # Si la version détectée chevauche la plage du CVE
            if start_ver <= range_end and end_ver >= range_start:
                cves_found.append(cve_id)
                break  # pas besoin de vérifier les autres plages pour ce CVE

    return sorted(set(cves_found))

def save_cve_database(db, path="files/cve_database.json"):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=4)

def add_cve(product, min_version, max_version, cve_id, db_path="files/cve_database.json"):
    """
    Add a new CVE entry or a new version range for an existing CVE.
    """
    db = load_cve_database(db_path)

    if product not in db:
        db[product] = {}

    # Initialize list for this CVE if it doesn't exist
    if cve_id not in db[product]:
        db[product][cve_id] = []

    # Check if this exact range already exists
    for r in db[product][cve_id]:
        if r[0] == min_version and r[1] == max_version:
            print(f"{cve_id} with range [{min_version}, {max_version}] already exists for {product}. Skipping.")
            return

    # Append the new range
    db[product][cve_id].append([min_version, max_version])
    save_cve_database(db, db_path)
    print(f"Added {cve_id} with range [{min_version}, {max_version}] to {product}.")



def sha256_bytes(data):
    sha = hashlib.sha256()
    sha.update(data)
    return sha.hexdigest()


def get_modified_files_among_versions(files_per_version_hash, candidate_versions):
    """
    Returns a set of file paths that have different hashes across candidate versions.
    Prints the names of modified files.
    """
    modified_files = set()
    all_files = set()
    for ver in candidate_versions:
        all_files.update(f["path"] for f in files_per_version_hash.get(ver, []))

    print("\nChecking which files are modified across candidate versions:\n")
    for f in sorted(all_files):
        hashes = set()
        for ver in candidate_versions:
            for file_entry in files_per_version_hash.get(ver, []):
                if file_entry["path"] == f:
                    hashes.add(file_entry["sha256"])
        if len(hashes) > 1:
            print(f"  ↪ Modified: {f}")
            modified_files.add(f)

    return modified_files


def calculate_hash_with_curl(base_url, file_paths):
    results = {}
    total = len(file_paths)

    for i, path in enumerate(file_paths, 1):
        local_file = os.path.basename(path)
        print(f"[{i}/{total}] Downloading & hashing: {path}")

        try:
            curl_cmd = ["curl", "-s", "-o", local_file, f"{base_url.rstrip('/')}/{path}"]
            curl_result = subprocess.run(curl_cmd, capture_output=True)
            if curl_result.returncode != 0:
                print(f"[ERROR] Failed to download {path}")
                continue

            sha_cmd = ["sha256sum", local_file]
            sha_result = subprocess.run(sha_cmd, capture_output=True, text=True)
            if sha_result.returncode == 0:
                sha256_hash = sha_result.stdout.split()[0]
                results[path] = sha256_hash
            else:
                print(f"[ERROR] Failed to hash {path}")

        finally:
            if os.path.exists(local_file):
                os.remove(local_file)

    return results


def filter_versions_by_hash(files_per_version_hash, candidate_versions, hash_results):
    matching_versions = []
    for ver in candidate_versions:
        version_files = {f["path"]: f["sha256"] for f in files_per_version_hash.get(ver, [])}
        all_match = True
        for path, calculated_hash in hash_results.items():
            expected_hash = version_files.get(path)
            if expected_hash is None or expected_hash != calculated_hash:
                all_match = False
                break
        if all_match:
            matching_versions.append(ver)
    return matching_versions


def format_version_as_wildcard(version_str):
    parts = version_str.split(".")
    if len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}.*"
    return version_str + ".*"


def format_version_range_as_wildcard(start_version, end_version):
    return f"{format_version_as_wildcard(start_version)} → {format_version_as_wildcard(end_version)}"

def detect_version(base_url, verbose=True):
    """
    Try to detect product version from page resources.
    Works for Confluence and Jira (basic approach).
    """
    paths = ["/../", "/../login.action","/../about/about-page-content.vm"]

    version_pattern = re.compile(
        r'(?:Confluence\s*|<meta[^>]*name="ajs-version-number"[^>]*content="|<input[^>]*title="JiraVersion"[^>]*value=)"?([1-9]\.\d{1,2}(?:\.\d{1,2})?)"?'
    )
    for path in paths:
        url = base_url.rstrip("/") + path
        try:
            if verbose:
                print(f"[+] Checking {url}")
            r = requests.get(url, timeout=5, verify=False)
            if verbose:
                print(f"    Status: {r.status_code}")

            # Search in body
            match = version_pattern.search(r.text)
            if match:
                return match.group(1)


        except requests.RequestException as e:
            if verbose:
                print(f"    Error fetching {url}: {e}")

    return None

def scan_and_detect_version(files_per_version_json, files_per_version_hash_json, base_url, timeout=60, debug=False, threshold=0.1):
    with open(files_per_version_json, "r", encoding="utf-8") as f:
        files_per_version = json.load(f)

    with open(files_per_version_hash_json, "r", encoding="utf-8") as f:
        files_per_version_hash = json.load(f)

    all_files = set()
    for file_list in files_per_version.values():
        all_files.update(file_list)

    print(f"Scanning {len(all_files)} unique files against {base_url}...\n")

    found_files = []
    for path in sorted(all_files):
        file_url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = requests.head(file_url, timeout=timeout, allow_redirects=False)
            if r.status_code == 200:
                found_files.append(path)
                print(f"[FOUND] {path}")
            elif debug:
                print(f"[MISS] {path} -> HTTP {r.status_code}")
        except requests.RequestException as e:
            if debug:
                print(f"[ERROR] {file_url} -> {type(e).__name__}: {e}")

    print(f"\nScan complete: {len(found_files)} files found.\n")

    version_matches = []
    for ver, file_list in files_per_version.items():
        matched = [f for f in file_list if f in found_files]
        match_ratio = len(matched) / len(file_list) if file_list else 0
        if match_ratio >= threshold:
            version_matches.append((ver, match_ratio, matched, len(file_list)))

    if not version_matches:
        print("No version matched the found files.")
        return

    full_matches = [v for v in version_matches if v[1] == 1.0]
    if full_matches:
        max_files_matched = max(v[3] for v in full_matches)
        version_matches = [v for v in full_matches if v[3] == max_files_matched]

    version_matches.sort(key=lambda x: version.parse(x[0]))

    print("Candidate Versions Based on File Presence:\n")
    for ver, ratio, matched_files, total in version_matches:
        print(f"Version {ver} -> {len(matched_files)} / {total} files matched ({ratio:.2%})")

    candidate_versions = [v[0] for v in version_matches]

    all_modified_files = get_modified_files_among_versions(files_per_version_hash, candidate_versions)
    modified_files = all_modified_files.intersection(found_files)

    print(f"\nOnly {len(modified_files)} modified files need to be hashed out of {len(found_files)} total found files\n")

    hash_results = calculate_hash_with_curl(base_url, modified_files)

    matching_versions = filter_versions_by_hash(files_per_version_hash, candidate_versions, hash_results)

    if matching_versions:
        if len(matching_versions) == 1:
            print(f"\nFinal detected version: {format_version_as_wildcard(matching_versions[0])}")
        else:
            print(f"\nFinal detected version range: {format_version_range_as_wildcard(matching_versions[0], matching_versions[-1])}")
        return matching_versions  # on retourne les versions trouvées
        
    else:
        print("\nNo versions match the calculated hashes exactly.")
        # NEW BEHAVIOR: fallback to highest match ratio candidate(s)
        if version_matches:
            best_ratio = max(v[1] for v in version_matches)
            best_matches = [v for v in version_matches if v[1] == best_ratio]
            if len(best_matches) == 1:
                print(f"Falling back to best match: {format_version_as_wildcard(best_matches[0][0])} "
                      f"({best_matches[0][1]*100:.2f}% files matched)")
                return [best_matches[0][0]]
            else:
                print(f"Falling back to best match range: "
                      f"{format_version_range_as_wildcard(best_matches[0][0], best_matches[-1][0])} "
                      f"({best_ratio*100:.2f}% files matched)")
                return [best_matches[0][0], best_matches[-1][0]]
            return []

def load_json(path):
    if not os.path.exists(path):
        return {}
    with open(path, "r") as f:
        return json.load(f)

def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=4, sort_keys=True)

def sha256sum(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def download_and_extract(url):
    tmpdir = tempfile.mkdtemp()
    tar_path = os.path.join(tmpdir, "package.tar.gz")

    print(f"Downloading {url} ...")
    urllib.request.urlretrieve(url, tar_path)

    print(f"Extracting {tar_path} ...")
    with tarfile.open(tar_path, "r:gz") as tar:
        tar.extractall(path=tmpdir)

    return tmpdir

def find_includes_folder(root_dir):
    candidates = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        if os.path.basename(dirpath) == "includes":
            candidates.append(dirpath)

    # Sort candidates by depth: shallowest first
    if candidates:
        candidates.sort(key=lambda p: p.count(os.sep))
        return candidates[0]  # top-level includes
    return None

def collect_js_files(includes_dir):
    js_files = []
    for dirpath, _, filenames in os.walk(includes_dir):
        for file in filenames:
            if file.endswith(".js") or file.endswith(".jsp"):
                full_path = os.path.join(dirpath, file)
                rel_path = os.path.relpath(full_path, includes_dir)
                js_files.append({
                    "path": rel_path.replace("\\", "/"),
                    "sha256": sha256sum(full_path)
                })
    # sort by path for consistent ordering
    js_files.sort(key=lambda x: x["path"])
    return js_files

def detect_version_from_url(url):
    m = re.search(r"(\d+\.\d+(?:\.\d+)*)", url)
    return m.group(1) if m else None

def add_new_version_from_url(version, url, files_per_version_json, files_per_version_hash_json):
    files_per_version = load_json(files_per_version_json)
    files_per_version_hash = load_json(files_per_version_hash_json)
    if version in files_per_version:
        print(f"Version {version} already exists in {files_per_version_json}. Skipping.")
        return
    tmpdir = download_and_extract(url)
    includes_dir = find_includes_folder(tmpdir)
    if not includes_dir:
        print("Could not find 'includes' folder inside the archive.")
        shutil.rmtree(tmpdir)
        sys.exit(1)

    print(f"Found includes folder: {includes_dir}")
    files = collect_js_files(includes_dir)

    print(f"Found {len(files)} JSfiles. Updating JSON databases...")

    files_per_version[version] = [f["path"] for f in files]
    files_per_version_hash[version] = files

    save_json(files_per_version_json, files_per_version)
    save_json(files_per_version_hash_json, files_per_version_hash)

    shutil.rmtree(tmpdir)
    print(f"Version {version} added successfully to JSON databases!")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python3 detect_version.py --detect <BASE_URL> <PRODUCT: jira|confluence>")
        print("  python3 detect_version.py --add-version <URL> <PRODUCT: jira|confluence> [VERSION]")
        print("  python3 detect_version.py --add-cve <PRODUCT: jira|confluence> <MIN_VERSION> <MAX_VERSION> <CVE_ID>")
        sys.exit(1)

    mode = sys.argv[1]

    if mode == "--add-version":
        if len(sys.argv) < 4:
            print("Usage: python3 detect_version.py --add-version <URL> <PRODUCT: jira|confluence> [VERSION]")
            sys.exit(1)

        url = sys.argv[2]
        product = sys.argv[3].lower()
        version_str = sys.argv[4] if len(sys.argv) >= 5 else detect_version_from_url(url)

        if product == "jira":
            files_per_version_json = "files/files_per_version_jira.json"
            files_per_version_hash_json = "files/files_per_version_jira_hash.json"
        elif product == "confluence":
            files_per_version_json = "files/files_per_version_confluence.json"
            files_per_version_hash_json = "files/files_per_version_confluence_hash.json"
        else:
            print("Unknown product. Use 'jira' or 'confluence'.")
            sys.exit(1)

        if not version_str:
            print("Could not auto-detect version from URL. Please provide version explicitly.")
            sys.exit(1)

        print(f"🔧 Adding version {version_str} from {url}")
        add_new_version_from_url(version_str, url, files_per_version_json, files_per_version_hash_json)
        sys.exit(0)

    elif mode == "--detect":
        if len(sys.argv) < 4:
            print("Usage: python3 detect_version.py --detect <BASE_URL> <PRODUCT: jira|confluence>")
            sys.exit(1)

        base_url = sys.argv[2].rstrip("/") + "/includes/"
        product = sys.argv[3].lower()

        if product == "jira":
            files_per_version_json = "files/files_per_version_jira.json"
            files_per_version_hash_json = "files/files_per_version_jira_hash.json"
        elif product == "confluence":
            files_per_version_json = "files/files_per_version_confluence.json"
            files_per_version_hash_json = "files/files_per_version_confluence_hash.json"
        else:
            print("Unknown product. Use 'jira' or 'confluence'.")
            sys.exit(1)

        matching_versions = detect_version(base_url, verbose=True)
        if not matching_versions:
            matching_versions = scan_and_detect_version(files_per_version_json, files_per_version_hash_json, base_url)
        else:
            matching_versions = [matching_versions]
            print(f"\nDetected version via page resources: {matching_versions[0]}")

        cve_db = load_cve_database()
        detected_versions = matching_versions if matching_versions else [best_matches[0][0], best_matches[-1][0]]
        cves = find_cves_for_version(product, detected_versions, cve_db)

        if cves:
            print("\nPotential CVEs affecting this version range:")
            for cve in cves:
                print(f"   - {cve}")
        else:
            print("\nNo known CVEs found for this version range in database.")

    elif mode == "--add-cve":
        # New mode: add CVE
        if len(sys.argv) < 6:
            print("Usage: python3 detect_version.py --add-cve <PRODUCT: jira|confluence> <MIN_VERSION> <MAX_VERSION> <CVE_ID>")
            sys.exit(1)

        product = sys.argv[2].lower()
        min_version = sys.argv[3]
        max_version = sys.argv[4]
        cve_id = sys.argv[5]

        if product not in ["jira", "confluence"]:
            print("Unknown product. Use 'jira' or 'confluence'.")
            sys.exit(1)

        # Automatically convert single-version CVE to range
        if max_version is None or max_version.strip() == "":
            max_version = min_version

        database_json = "files/cve_database.json"
        add_cve(product, min_version, max_version, cve_id, database_json)
        sys.exit(0)

    else:
        print(f"Unknown option: {mode}")
        print("Use --detect, --add-version, or --add-cve")
        sys.exit(1)

