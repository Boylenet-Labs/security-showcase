#!/usr/bin/env python3
"""Offline container and registry audit. Supply one or more evidence groups.

Runtime scope covers image conformance, OOM kills and restart counts only.
A PASS does not establish service availability or liveness.

--compose-files accepts Compose JSON or simple block YAML with literal image
fields. For templates, anchors or flow syntax export docker compose config
--format json first. Use unique service names across files.
--runtime-inspect accepts a docker inspect array or a JSON object with
schema_version 1, containers (inspect array), and dangling_gb (aggregate
GiB) or images (Docker image inspect array with RepoTags and Size in bytes).
Bare arrays only cover container state and pins. An explicit disk limit
requires disk evidence. Match Compose by service label or exact Name.
Config.Image is the requested reference. Optional RepoDigests describe
the resolved image. Docker's Image config ID is not a registry digest.
--registry-probes takes JSON with schema_version 1 and probes containing
{url, ok} (boolean ok) or {url, status_code} (HTTP integer).
--npmrc-snapshots takes raw npmrc, pip or Docker config files. Supply
--retired-hosts with these files, using hostnames/IPs or one host per line
in a file. Only supplied evidence is assessed. No input values are printed.
Exit 0 PASS, 1 FAIL, 2 UNKNOWN (missing or invalid evidence or usage).
"""

import argparse
import ipaddress
import json
import math
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit


def require(condition):
    if not condition:
        raise ValueError("invalid evidence")


def number(value, integer=False):
    require(type(value) is int or (not integer and type(value) is float))
    require(value >= 0 and math.isfinite(value))
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)


def reject_constant(_):
    raise ValueError("nonfinite number")


def versioned(data):
    require(type(data["schema_version"]) is int and data["schema_version"] == 1)
    return data


def rows(data, allow_empty=False):
    require(isinstance(data, list) and (allow_empty or data))
    require(all(isinstance(row, dict) for row in data))
    return data


def compose_services(raw):
    if raw.lstrip().startswith("{"):
        data = decode(raw)
        if "schema_version" in data:
            versioned(data)
        services = data["services"]
        require(isinstance(services, dict) and services)
        return {name: spec["image"] for name, spec in services.items()}

    # Track mapping depth so environment.image cannot substitute for an image.
    services = {}
    active = seen = False
    service_indent = field_indent = None
    for line in raw.splitlines():
        require("\t" not in line)
        text = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].rstrip()
        if not text or text == "---" and not seen:
            continue
        indent = len(text) - len(text.lstrip())
        key, sep, value = text.strip().partition(":")
        key, value = key.strip().strip("'\""), value.strip()
        if indent == 0:
            require(sep and key not in ("include", "schema_version"))
            active = key == "services"
            if active:
                require(not seen and not value)
                seen = True
        elif active:
            if service_indent is None:
                service_indent = indent
            require(indent >= service_indent)
            if indent == service_indent:
                require(sep and not value and key not in services)
                name = key
                services[name] = None
                field_indent = None
            else:
                if field_indent is None:
                    field_indent = indent
                require(indent >= field_indent)
                if indent == field_indent:
                    require(sep and key not in ("<<", "extends"))
                    if key == "image":
                        require(services[name] is None)
                        if value.startswith(("'", '"')):
                            require(len(value) > 1 and value[-1] == value[0])
                            value = value[1:-1]
                        services[name] = value
    require(services and all(services.values()))
    return services


def reference(image, strict, faults, source):
    repo_tag, _, digest = image.partition("@")
    if "@" in image:
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest))
    path, _, leaf = repo_tag.rpartition("/")
    leaf, _, tag = leaf.partition(":")
    require(re.fullmatch(r"[a-z0-9][a-z0-9._-]*", leaf))
    require(
        not repo_tag.endswith(":") and (not tag or re.fullmatch(r"[\w.-]{1,128}", tag))
    )
    if "/" in repo_tag:
        require(re.fullmatch(r"[a-z0-9._-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)*", path))
    if not digest and (strict or tag in ("", "latest")):
        faults.append(source + "_unpinned")
    return (path + "/" if path else "") + leaf, digest or ":" + (tag or "latest")


def disk_usage(data):
    if "images" not in data:
        return number(data["dangling_gb"])
    total = 0
    for image in rows(data["images"], allow_empty=True):
        tags = image["RepoTags"]
        require(tags is None or isinstance(tags, list))
        require(all(isinstance(tag, str) and tag for tag in tags or []))
        size = number(image["Size"], integer=True)
        if not tags or all(tag == "<none>:<none>" for tag in tags):
            total += size
    usage = total / 2**30
    if "dangling_gb" in data:
        require(number(data["dangling_gb"]) == usage)
    return usage


def audit_runtime(data, manifest, strict, max_restarts, max_dangling_gb):
    number(max_restarts, integer=True)
    faults = []
    result = {"faults": faults}
    if isinstance(data, list):
        require(max_dangling_gb is None)
        containers = rows(data)
        result["disk_checked"] = False
    else:
        containers = rows(versioned(data)["containers"])
        limit = number(5 if max_dangling_gb is None else max_dangling_gb)
        usage = disk_usage(data)
        result.update(disk_checked=True, dangling_gb=usage)
        if usage > limit:
            faults.append("dangling_over_limit")
    missing = set(manifest)
    for index, item in enumerate(containers):
        config = item["Config"]
        labels = config.get("Labels")
        name = ({} if labels is None else labels).get("com.docker.compose.service")
        if name is None:
            name = item.get("Name", "").lstrip("/")
        require(isinstance(name, str) and (name or not manifest))
        source = f"container[{index}]"
        repo, version = reference(config["Image"], strict, faults, source)
        if "RepoDigests" in item:
            resolved = item["RepoDigests"]
            require(isinstance(resolved, list) and resolved)
            pairs = [reference(ref, True, faults, source) for ref in resolved]
            if not any(
                resolved_repo == repo and (version.startswith(":") or version == digest)
                for resolved_repo, digest in pairs
            ):
                faults.append(source + "_resolved_drift")
        if manifest:
            missing.discard(name)
            if name not in manifest or manifest[name] != (repo, version):
                faults.append(source + "_manifest_drift")
        oom = item["State"]["OOMKilled"]
        require(type(oom) is bool)
        if oom:
            faults.append(source + "_oom")
        if number(item["RestartCount"], integer=True) > max_restarts:
            faults.append(source + "_restart_loop")
    if missing:
        faults.append("missing_runtime_service")
    result["containers"] = len(containers)
    return result


def retired_pattern(entries):
    hosts = set()
    for entry in entries:
        path = Path(entry)
        lines = (
            path.read_text(encoding="utf8").splitlines() if path.is_file() else [entry]
        )
        for line in lines:
            host = line.partition("#")[0].strip().lower()
            if not host:
                continue
            try:
                address = ipaddress.ip_address(host)
                hosts.update((address.compressed, address.exploded))
            except ValueError:
                host = host.rstrip(".")
                require(re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host))
                hosts.add(host)
    require(hosts)
    return re.compile(
        r"(?<![\w-])(?:" + "|".join(map(re.escape, hosts)) + r")(?![\w-]|\.[\w-])", re.I
    )


def audit_registry(probes, snapshots, retired):
    faults = []
    count = 0
    if probes is not None:
        for index, probe in enumerate(rows(versioned(probes)["probes"])):
            url = probe["url"]
            parsed = urlsplit(url)
            require(
                parsed.scheme in ("http", "https")
                and parsed.hostname
                and not re.search(r"\s", url)
                and parsed.port != 0
            )
            require("ok" in probe or "status_code" in probe)
            ok = probe.get("ok", True)
            require(type(ok) is bool)
            status = number(probe.get("status_code", 200), integer=True)
            require(100 <= status <= 599)
            if not ok or not 200 <= status < 300:
                faults.append(f"probe[{index}]_unreachable")
            if retired and retired.search(url):
                faults.append(f"probe[{index}]_retired")
            count += 1
    for index, path in enumerate(snapshots):
        raw = path.read_text(encoding="utf8")
        require(retired and raw.strip() and "\0" not in raw)
        if raw.lstrip().startswith("{"):
            config = decode(raw)
            if "schema_version" in config:
                versioned(config)
            raw = json.dumps(config, ensure_ascii=False)
        if retired.search(raw):
            faults.append(f"config[{index}]_retired")
    return {"probes": count, "configs": len(snapshots), "faults": faults}


def write_metrics(path, inputs, report):
    require(not any(os.path.islink(p) for p in (path, *path.parents)))
    require(
        not path.exists()
        or (path.is_file() and all(not path.samefile(p) for p in inputs if p.exists()))
    )
    scope_json = json.dumps(report["audit_scope"])
    checks_avail_json = json.dumps(report["checks_service_availability"])
    pass_val = int(report["status"] == "PASS")
    faults_val = len(report["faults"])
    output = (
        f"# audit_scope={scope_json} checks_service_availability={checks_avail_json}\n"
        "# HELP bd_p3_ctrdig_scope_info Explicit audit scope metadata (image conformance, OOM, restarts only; does not check live service availability)\n"
        "# TYPE bd_p3_ctrdig_scope_info gauge\n"
        'bd_p3_ctrdig_scope_info{audit_scope="image_conformance_oom_restarts_only",checks_service_availability="false"} 1\n'
        "# TYPE bd_p3_ctrdig_pass gauge\n"
        f"bd_p3_ctrdig_pass {pass_val}\n"
        "# TYPE bd_p3_ctrdig_faults gauge\n"
        f"bd_p3_ctrdig_faults {faults_val}\n"
    )
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as temp:
        try:
            temp.write(output)
            temp.close()
            os.chmod(temp.name, 0o644)
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error("invalid arguments or threshold (see --help)")


def main(argv=None):
    parser = Parser(
        description=__doc__,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--compose-files", type=Path, nargs="+", action="extend", default=[]
    )
    parser.add_argument("--runtime-inspect", type=Path)
    parser.add_argument(
        "--require-sha256",
        action="store_true",
        help="also reject version tags without pins",
    )
    parser.add_argument("--registry-probes", type=Path)
    parser.add_argument(
        "--npmrc-snapshots", type=Path, nargs="+", action="extend", default=[]
    )
    parser.add_argument("--retired-hosts", nargs="+", action="extend", default=[])
    parser.add_argument("--max-restarts", type=int, help="default 3")
    parser.add_argument(
        "--max-dangling-gb", type=float, help="default 5 GiB with disk evidence"
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--prom-out", type=Path)
    args = parser.parse_args(argv)
    inputs = (
        args.compose_files
        + args.npmrc_snapshots
        + [p for p in (args.runtime_inspect, args.registry_probes) if p]
    )
    report = {
        "schema_version": 1,
        "audit_scope": "image_conformance_oom_restarts_only",
        "checks_service_availability": False,
        "faults": [],
    }
    faults = report["faults"]
    stage = "input_selection"
    try:
        require(inputs)
        require(
            args.runtime_inspect
            or (args.max_restarts is None and args.max_dangling_gb is None)
        )
        require(not args.require_sha256 or args.compose_files or args.runtime_inspect)
        require(not args.retired_hosts or args.npmrc_snapshots or args.registry_probes)
        stage = "compose"
        manifest = {}
        for path in args.compose_files:
            for name, image in compose_services(
                path.read_text(encoding="utf8")
            ).items():
                require(re.fullmatch(r"[\w.-]+", name) and name not in manifest)
                manifest[name] = reference(
                    image, args.require_sha256, faults, f"service[{len(manifest)}]"
                )
        if manifest:
            report["services"] = len(manifest)
        if args.runtime_inspect:
            stage = "runtime"
            runtime = audit_runtime(
                decode(args.runtime_inspect.read_text(encoding="utf8")),
                manifest,
                args.require_sha256,
                3 if args.max_restarts is None else args.max_restarts,
                args.max_dangling_gb,
            )
            faults.extend(runtime.pop("faults"))
            report.update(runtime)
        if args.registry_probes or args.npmrc_snapshots:
            stage = "registry"
            retired = (
                retired_pattern(args.retired_hosts) if args.retired_hosts else None
            )
            probes = (
                decode(args.registry_probes.read_text(encoding="utf8"))
                if args.registry_probes
                else None
            )
            require(not args.registry_probes or probes is not None)
            registry = audit_registry(probes, args.npmrc_snapshots, retired)
            faults.extend(registry.pop("faults"))
            report.update(registry)
        report["status"] = "FAIL" if faults else "PASS"
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OverflowError,
        RecursionError,
    ):
        report.update(status="UNKNOWN", error=stage)
    if args.prom_out:
        try:
            write_metrics(
                args.prom_out, inputs + list(map(Path, args.retired_hosts)), report
            )
        except (OSError, ValueError):
            report.update(status="UNKNOWN", error="prom_out")
    print(
        json.dumps(report, sort_keys=True)
        if args.json
        else " ".join([report["status"], report.get("error", ""), *faults]).strip()
    )
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
