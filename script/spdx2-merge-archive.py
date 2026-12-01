#!/usr/bin/env python3
"""Merge the Yocto SPDX 2.2 archive of an image into a single SPDX document.

With create-spdx-2.2 (scarthgap), the image SBOM is an archive
(<image>.spdx.tar.zst) holding one document per package, per runtime
dependency set and per recipe, plus the image document that links them all
through externalDocumentRefs. Most tools (DependencyTrack...) only import a
single document, so this script merges the archive into one SPDX 2.2 JSON
document named after the image.

How it works
------------
- The image document is the one whose namespace no other document references
  (it is also the root listed last by Yocto); its name, namespace and
  creationInfo are kept for the merged document.
- Packages, files and snippets of every document are copied. An SPDXID
  already used by another document gets a numbered suffix (Yocto ids are
  normally unique, so this should not happen).
- "DocumentRef-x:SPDXRef-y" references to a merged document become plain
  "SPDXRef-y"; references to documents absent from the archive are kept with
  their externalDocumentRefs entry.
- Relationships to whole documents (AMENDS, DESCRIBES of the sub documents,
  OTHER "Runtime dependencies for ...") are dropped: the merged document
  replaces them. The merged document DESCRIBES the image package.
- Extracted licenses (LicenseRef-*) are merged; a LicenseRef with a different
  text in two documents gets a numbered suffix.
- --exclude-native drops the documents of native/cross recipes (build host
  tools) and every relationship to their elements.
- --exclude-sources drops the downloaded sources of the recipes
  (SPDXRef-Download-*, named <recipe>-source-<n>: one per SRC_URI entry,
  without version nor purl) and their relationships.
- --image-only keeps only what is installed in the image: the image package,
  the packages it CONTAINS, and the recipes they are GENERATED_FROM (which
  carry the CPE and the "CVEs fixed" of the packages). Recipes that only
  build other recipes, native tools, sources, files and BUILD_DEPENDENCY_OF
  relationships are dropped. This is what vulnerability tools need.

Only the Python standard library is used (plus the zstd command when the
Python tarfile module cannot read zstd archives, Python < 3.14).
"""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

NATIVE_RE = re.compile(
    r"(-native$|^nativesdk-|-cross(-|$)|-crosssdk(-|$)|-cross-canadian(-|$))"
)
DOCUMENT_ID = "SPDXRef-DOCUMENT"
DOWNLOAD_PREFIX = "SPDXRef-Download-"
SPECIAL_VALUES = {"NOASSERTION", "NONE"}
LICENSE_REF_RE = re.compile(r"(?:(DocumentRef-[A-Za-z0-9.+-]+):)?(LicenseRef-[A-Za-z0-9.+-]+)")
TOOL = "Tool: spdx2-merge-archive.py"


# --------------------------------------------------------------------------
# Input
# --------------------------------------------------------------------------
def read_archive(path):
    """Return {member name: parsed JSON} for every .json file of the input."""
    if os.path.isdir(path):
        docs = {}
        for name in sorted(os.listdir(path)):
            if name.endswith(".json"):
                with open(os.path.join(path, name), encoding="utf-8") as f:
                    docs[name] = json.load(f)
        return docs

    try:
        tar = tarfile.open(path)  # handles gz/bz2/xz, and zst from Python 3.14
    except tarfile.TarError:
        if not shutil.which("zstd"):
            sys.exit(f"{path}: cannot read the archive (zstd command not found)")
        data = subprocess.run(["zstd", "-dc", path], check=True,
                              stdout=subprocess.PIPE).stdout
        tar = tarfile.open(fileobj=io.BytesIO(data))
    docs = {}
    with tar:
        for member in tar:
            if member.isfile() and member.name.endswith(".json"):
                docs[os.path.basename(member.name)] = json.load(tar.extractfile(member))
    return docs


def spdx_documents(files):
    """Keep the SPDX documents, ordered as in index.json when present."""
    docs = {n: d for n, d in files.items()
            if isinstance(d, dict) and str(d.get("spdxVersion", "")).startswith("SPDX-")}
    order = [e.get("filename") for e in files.get("index.json", {}).get("documents", [])]
    ordered = [n for n in order if n in docs]
    ordered += sorted(n for n in docs if n not in ordered)
    return [docs[n] for n in ordered]


def find_image_document(docs):
    referenced = {ref["spdxDocument"]
                  for d in docs for ref in d.get("externalDocumentRefs", [])}
    roots = [d for d in docs if d["documentNamespace"] not in referenced]
    if len(roots) != 1:
        names = ", ".join(d.get("name", "?") for d in roots) or "none"
        sys.exit(f"cannot find the image document: {len(roots)} root documents ({names})")
    return roots[0]


def is_native_recipe_doc(doc):
    name = doc.get("name", "")
    return name.startswith("recipe-") and bool(NATIVE_RE.search(name[len("recipe-"):]))


# --------------------------------------------------------------------------
# Merge
# --------------------------------------------------------------------------
class Merger:
    def __init__(self, docs, exclude_sources=False):
        self.docs = docs
        self.exclude_sources = exclude_sources
        self.excluded_elements = 0
        self.namespaces = {d["documentNamespace"] for d in docs}
        self.ids = {}          # (namespace, local id) -> merged id
        self.used_ids = set()
        self.licenses = {}     # (namespace, LicenseRef) -> merged LicenseRef
        self.license_infos = {}  # merged LicenseRef -> extracted licensing info
        self.external_refs = {}  # external namespace -> merged externalDocumentRef
        self.unresolved = 0

    @staticmethod
    def unique(name, used):
        candidate, n = name, 1
        while candidate in used:
            n += 1
            candidate = f"{name}-{n}"
        return candidate

    def is_excluded(self, elem):
        return self.exclude_sources and elem["SPDXID"].startswith(DOWNLOAD_PREFIX)

    def register_ids(self):
        for d in self.docs:
            ns = d["documentNamespace"]
            for key in ("packages", "files", "snippets"):
                for elem in d.get(key, []):
                    if self.is_excluded(elem):
                        self.excluded_elements += 1
                        continue  # not registered: references resolve to None
                    merged = self.unique(elem["SPDXID"], self.used_ids)
                    self.used_ids.add(merged)
                    self.ids[(ns, elem["SPDXID"])] = merged

    def register_licenses(self):
        texts = {}
        for d in self.docs:
            ns = d["documentNamespace"]
            for info in d.get("hasExtractedLicensingInfos", []):
                lid = info["licenseId"]
                key = (lid, info.get("extractedText"))
                if key not in texts:
                    merged = self.unique(lid, self.license_infos)
                    texts[key] = merged
                    self.license_infos[merged] = dict(info, licenseId=merged)
                self.licenses[(ns, lid)] = texts[key]

    def external_ref_id(self, doc_refs, ref_id):
        """Keep a reference to a document that is not in the archive."""
        ref = doc_refs[ref_id]
        ns = ref["spdxDocument"]
        if ns not in self.external_refs:
            used = {r["externalDocumentId"] for r in self.external_refs.values()}
            self.external_refs[ns] = dict(ref, externalDocumentId=self.unique(ref_id, used))
        return self.external_refs[ns]["externalDocumentId"]

    def resolve(self, doc, doc_refs, value):
        """Merged id of an element reference, None for a whole document or a
        removed element."""
        if value in SPECIAL_VALUES:
            return value
        if ":" in value:
            ref_id, local = value.split(":", 1)
            ref = doc_refs.get(ref_id)
            if ref is None:
                self.unresolved += 1
                return value
            ns = ref["spdxDocument"]
            if ns not in self.namespaces:
                if ns in self.excluded:
                    return None
                return f"{self.external_ref_id(doc_refs, ref_id)}:{local}"
        else:
            ns, local = doc["documentNamespace"], value
        if local == DOCUMENT_ID:
            return None
        return self.ids.get((ns, local))

    def resolve_license(self, doc, doc_refs, expr):
        def repl(m):
            ref_id, lid = m.group(1), m.group(2)
            if ref_id is None:
                ns = doc["documentNamespace"]
            else:
                ref = doc_refs.get(ref_id)
                if ref is None:
                    return m.group(0)
                ns = ref["spdxDocument"]
                if ns not in self.namespaces:
                    return f"{self.external_ref_id(doc_refs, ref_id)}:{lid}"
            return self.licenses.get((ns, lid), lid)
        return LICENSE_REF_RE.sub(repl, expr)

    def merge(self, image, excluded):
        self.excluded = excluded
        self.register_ids()
        self.register_licenses()

        packages, files, snippets, relationships = [], [], [], []
        seen_rel = set()
        for d in self.docs:
            refs = {r["externalDocumentId"]: r for r in d.get("externalDocumentRefs", [])}
            res = lambda v, d=d, refs=refs: self.resolve(d, refs, v)
            lic = lambda v, d=d, refs=refs: self.resolve_license(d, refs, v)

            for key, out in (("packages", packages), ("files", files), ("snippets", snippets)):
                for elem in d.get(key, []):
                    if self.is_excluded(elem):
                        continue
                    elem = dict(elem, SPDXID=res(elem["SPDXID"]))
                    for field in ("licenseConcluded", "licenseDeclared"):
                        if field in elem:
                            elem[field] = lic(elem[field])
                    for field in ("licenseInfoFromFiles", "licenseInfoInFiles",
                                  "licenseInfoInSnippets"):
                        if field in elem:
                            elem[field] = [lic(v) for v in elem[field]]
                    if "hasFiles" in elem:
                        elem["hasFiles"] = [f for f in map(res, elem["hasFiles"]) if f]
                    if "snippetFromFile" in elem:
                        elem["snippetFromFile"] = res(elem["snippetFromFile"])
                    out.append(elem)

            for rel in d.get("relationships", []):
                src = res(rel["spdxElementId"])
                dst = res(rel["relatedSpdxElement"])
                if src is None or dst is None:
                    continue  # relationship to a whole document or removed element
                rel = dict(rel, spdxElementId=src, relatedSpdxElement=dst)
                key = json.dumps(rel, sort_keys=True)
                if key not in seen_rel:
                    seen_rel.add(key)
                    relationships.append(rel)

        image_ns = image["documentNamespace"]
        described = [self.ids[(image_ns, e["SPDXID"])] for e in image.get("packages", [])]
        relationships = [
            {"spdxElementId": DOCUMENT_ID, "relationshipType": "DESCRIBES",
             "relatedSpdxElement": i} for i in described
        ] + [r for r in relationships
             if not (r["spdxElementId"] == DOCUMENT_ID and r["relationshipType"] == "DESCRIBES")]

        creation = dict(image.get("creationInfo", {}))
        creators = list(creation.get("creators", []))
        if TOOL not in creators:
            creators.append(TOOL)
        creation["creators"] = creators

        merged = {
            "spdxVersion": image.get("spdxVersion", "SPDX-2.2"),
            "dataLicense": image.get("dataLicense", "CC0-1.0"),
            "SPDXID": DOCUMENT_ID,
            "name": image["name"],
            "documentNamespace": image_ns + "-merged",
            "creationInfo": creation,
        }
        if self.external_refs:
            merged["externalDocumentRefs"] = list(self.external_refs.values())
        if self.license_infos:
            merged["hasExtractedLicensingInfos"] = list(self.license_infos.values())
        merged["packages"] = packages
        if files:
            merged["files"] = files
        if snippets:
            merged["snippets"] = snippets
        merged["relationships"] = relationships
        return merged


def keep_image_only(merged):
    """Keep the image, its installed packages and their recipes.

    Returns the number of packages dropped."""
    rels = merged["relationships"]
    package_ids = {p["SPDXID"] for p in merged["packages"]}
    images = {r["relatedSpdxElement"] for r in rels
              if r["spdxElementId"] == DOCUMENT_ID and r["relationshipType"] == "DESCRIBES"}
    installed = {r["relatedSpdxElement"] for r in rels
                 if r["spdxElementId"] in images and r["relationshipType"] == "CONTAINS"}
    installed &= package_ids
    recipes = {r["relatedSpdxElement"] for r in rels
               if r["spdxElementId"] in installed and r["relationshipType"] == "GENERATED_FROM"}
    recipes &= package_ids
    keep = images | installed | recipes

    dropped = len(merged["packages"]) - len(keep)
    merged["packages"] = [{k: v for k, v in p.items() if k != "hasFiles"}
                          for p in merged["packages"] if p["SPDXID"] in keep]
    merged.pop("files", None)
    merged.pop("snippets", None)
    ends = keep | {DOCUMENT_ID}
    merged["relationships"] = [
        r for r in rels
        if r["spdxElementId"] in ends and r["relatedSpdxElement"] in ends
        and r["relationshipType"] != "BUILD_DEPENDENCY_OF"
    ]
    return dropped


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def default_output(path):
    base = path.rstrip("/")
    base = re.sub(r"\.tar(\.(zst|gz|bz2|xz))?$", "", base)
    return base + ".json" if base.endswith((".spdx", "-spdx")) else base + ".spdx.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("input",
                        help="SPDX archive of the image (<image>.spdx.tar.zst) "
                             "or a directory holding its extracted content")
    parser.add_argument("-o", "--output",
                        help="output file (default: archive name with .json, "
                             "e.g. <image>.spdx.tar.zst -> <image>.spdx.json)")
    parser.add_argument("--exclude-native", action="store_true",
                        help="drop native/cross recipes (build host tools)")
    parser.add_argument("--exclude-sources", action="store_true",
                        help="drop the downloaded sources of the recipes "
                             "(<recipe>-source-<n> packages)")
    parser.add_argument("--image-only", action="store_true",
                        help="keep only the packages installed in the image and "
                             "their recipes, without files nor build dependencies")
    args = parser.parse_args()

    docs = spdx_documents(read_archive(args.input))
    if not docs:
        sys.exit(f"{args.input}: no SPDX document found")
    image = find_image_document(docs)

    excluded = set()
    if args.exclude_native:
        excluded = {d["documentNamespace"] for d in docs if is_native_recipe_doc(d)}
        docs = [d for d in docs if d["documentNamespace"] not in excluded]

    merger = Merger(docs, exclude_sources=args.exclude_sources)
    merged = merger.merge(image, excluded)
    not_installed = keep_image_only(merged) if args.image_only else 0

    output = args.output or default_output(args.input)
    with open(output, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2)
        f.write("\n")

    print(f"{len(docs)} documents merged into {output} (document '{merged['name']}')")
    if excluded:
        print(f"  {len(excluded)} native/cross recipe documents excluded")
    if merger.excluded_elements:
        print(f"  {merger.excluded_elements} source packages excluded")
    if not_installed:
        print(f"  {not_installed} packages not installed in the image excluded")
    for key in ("packages", "files", "relationships", "hasExtractedLicensingInfos",
                "externalDocumentRefs"):
        if key in merged:
            print(f"  {key:28} {len(merged[key])}")
    if merger.unresolved:
        print(f"WARNING: {merger.unresolved} references to an unknown DocumentRef kept as is")


if __name__ == "__main__":
    main()
