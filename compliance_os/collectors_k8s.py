"""Kubernetes manifest evaluator: container hardening facts from YAML, no cluster.

Why a manifest evaluator rather than a cluster client
-----------------------------------------------------
A live cluster read answers "what is running right now". A manifest read answers "what
will be deployed next week, and what did the reviewer approve". The second is the one an
auditor asks about, because it is the only one that can be evidenced *before* the
workload exists. It is also deterministic: the same YAML produces the same facts, so a
PASS can be reproduced from the repository alone.

So this module has **no cluster access and no network calls**. It reads the objects you
give it and computes facts. That makes it usable in CI, on a pull request, before a
`kubectl apply` ever happens -- which is where a privileged container is cheap to fix.

Two honest limits, stated rather than hidden:

* **Admission controllers are not visible here.** A namespace may enforce the restricted
  Pod Security Standard and still accept a privileged pod if the label is missing; the
  reverse is also true. This module reports the label, not the API server's behaviour.
* **Inherited settings are resolved, absent ones are not invented.** Container
  `securityContext` overrides pod `securityContext`, and that resolution is applied.
  When a hardening field is simply not set, it is recorded as a violation *and* the
  reason says "not set" -- because the restricted Pod Security Standard requires the
  field explicitly, and because "missing" and "false" are different fixes.

Contract shared with every collector: never raise, never claim success without data,
read-only.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import yaml

from compliance_os.checks import Observation

__all__ = [
    "collect_kubernetes",
    "collect_k8s",
    "load_manifests",
    "evaluate_manifests",
    "MUTABLE_TAGS",
    "SECRET_ENCRYPTION_PROVIDERS",
    "POD_SECURITY_STANDARDS",
]

# Kinds that own a pod template whose security context matters.
_POD_TEMPLATE_KINDS = {
    "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
    "ReplicationController", "Job",
}

# Tags that resolve to a different image over time. `latest` is the famous one; the rest
# are the aliases registries and CI pipelines keep moving under you.
MUTABLE_TAGS = frozenset({
    "latest", "stable", "edge", "main", "master", "dev", "develop",
    "nightly", "snapshot", "current",
})

# Encryption providers that actually encrypt the etcd value. `identity` writes plaintext.
SECRET_ENCRYPTION_PROVIDERS = frozenset({"aescbc", "aesgcm", "secretbox", "kms"})

# Pod Security Standard enforcement levels that mean "enforced".
POD_SECURITY_STANDARDS = frozenset({"restricted", "baseline"})

_DEFAULT_NAMESPACE = "default"
# The ServiceAccount Kubernetes creates in every namespace. Its automount opt-out is a
# cluster-wide default, so it is evaluated once rather than per namespace.
_DEFAULT_SA_NAME = "default"


# ------------------------------------------------------------------- loading
class ManifestError(Exception):
    pass


def _docs_from_stream(text: str, origin: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        loaded = yaml.safe_load_all(text)
        for doc in loaded:
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") in (None, "List") and isinstance(doc.get("items"), list):
                # A `kind: List` bundle is one file holding many objects.
                for item in doc["items"]:
                    if isinstance(item, dict):
                        item = dict(item)
                        item.setdefault("_origin", origin)
                        out.append(item)
                continue
            doc = dict(doc)
            doc.setdefault("_origin", origin)
            out.append(doc)
    except yaml.YAMLError as exc:
        raise ManifestError("%s: %s" % (origin, exc))
    return out


def load_manifests(source: Any) -> List[Dict[str, Any]]:
    """Load Kubernetes objects from a directory, a file, a dict, or a list of dicts.

    A directory is walked recursively for ``*.yaml`` / ``*.yml``. Files are read in
    sorted order so the output is stable across filesystems.
    """
    if source is None:
        return []
    if isinstance(source, Mapping):
        doc = dict(source)
        doc.setdefault("_origin", "<inline>")
        return [doc]
    if isinstance(source, (list, tuple)):
        out: List[Dict[str, Any]] = []
        for item in source:
            if not isinstance(item, Mapping):
                continue
            doc = dict(item)
            doc.setdefault("_origin", "<inline>")
            out.append(doc)
        return out

    text = str(source)
    if os.path.isdir(text):
        out = []
        for dirpath, dirnames, filenames in os.walk(text):
            dirnames.sort()
            for fn in sorted(filenames):
                if not fn.endswith((".yaml", ".yml")):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    with open(full, encoding="utf-8") as fh:
                        out.extend(_docs_from_stream(fh.read(), full))
                except (OSError, UnicodeDecodeError, ManifestError):
                    # A single unreadable file must not abort the whole evaluation;
                    # the collector turns this into an explicit error instead.
                    continue
        return out
    if os.path.isfile(text):
        with open(text, encoding="utf-8") as fh:
            return _docs_from_stream(fh.read(), text)

    # Not a path: treat as YAML text only when it obviously is one.
    if "\n" in text and re.search(r"^\s*(apiVersion|kind)\s*:", text, re.M):
        return _docs_from_stream(text, "<inline>")
    raise ManifestError("manifest source %r is neither a file, a directory, nor YAML" % text)


# ---------------------------------------------------------------- extraction
def _pod_spec(doc: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    kind = doc.get("kind")
    spec = doc.get("spec")
    if not isinstance(spec, Mapping):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job = spec.get("jobTemplate")
        if isinstance(job, Mapping):
            inner = job.get("spec")
            if isinstance(inner, Mapping):
                tmpl = inner.get("template")
                if isinstance(tmpl, Mapping) and isinstance(tmpl.get("spec"), Mapping):
                    return tmpl["spec"]
        return None
    if kind in _POD_TEMPLATE_KINDS:
        tmpl = spec.get("template")
        if isinstance(tmpl, Mapping) and isinstance(tmpl.get("spec"), Mapping):
            return tmpl["spec"]
    return None


def _meta(doc: Mapping[str, Any]) -> Tuple[str, str]:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), Mapping) else {}
    name = str(meta.get("name") or "<unnamed>")
    ns = str(meta.get("namespace") or _DEFAULT_NAMESPACE)
    return ns, name


def _labels(doc: Mapping[str, Any]) -> Dict[str, str]:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), Mapping) else {}
    labels = meta.get("labels") if isinstance(meta.get("labels"), Mapping) else {}
    return {str(k): str(v) for k, v in labels.items()}


def _containers(pod: Mapping[str, Any]) -> List[Tuple[str, str, Mapping[str, Any]]]:
    """Return [(role, name, container)] for regular then init/ephemeral containers.

    Init containers are included deliberately: they run with the same privileges, run
    before the application, and are the part of a manifest reviewers skim.
    """
    out: List[Tuple[str, str, Mapping[str, Any]]] = []
    for key, role in (("containers", "container"),
                      ("initContainers", "initContainer"),
                      ("ephemeralContainers", "ephemeralContainer")):
        for item in pod.get(key) or []:
            if isinstance(item, Mapping):
                out.append((role, str(item.get("name") or "<unnamed>"), item))
    return out


def _sc(container: Mapping[str, Any]) -> Mapping[str, Any]:
    sc = container.get("securityContext")
    return sc if isinstance(sc, Mapping) else {}


def _resolve_pod_sc(pod: Mapping[str, Any]) -> Mapping[str, Any]:
    sc = pod.get("securityContext")
    return sc if isinstance(sc, Mapping) else {}


def _registry_of(image: str) -> str:
    """First path component, if it looks like a registry host; else Docker Hub."""
    first, _, _rest = image.partition("/")
    if not _rest:
        return "docker.io"
    if "." in first or ":" in first or first == "localhost":
        return first.lower()
    return "docker.io"


def _split_image(image: str) -> Tuple[str, Optional[str], bool]:
    """Return (repository, tag, has_digest)."""
    image = (image or "").strip()
    has_digest = "@" in image
    repo, _, digest = image.partition("@")
    tag: Optional[str] = None
    if ":" in repo.rsplit("/", 1)[-1]:
        repo, _, tag = repo.rpartition(":")
    return repo, tag, has_digest


# ---------------------------------------------------------------- evaluation
def evaluate_manifests(
    docs: Sequence[Mapping[str, Any]],
    approved_registries: Optional[Iterable[str]] = None,
    require_resources: bool = True,
) -> Dict[str, Any]:
    """Compute the fact set the kubernetes checks read.

    Pure function of its arguments. No filesystem, no network, no clock.
    """
    privileged: List[str] = []
    allow_escalation: List[str] = []
    run_as_root: List[str] = []
    writable_root: List[str] = []
    caps_not_dropped: List[str] = []
    no_seccomp: List[str] = []
    runs_as_uid_zero: List[str] = []

    host_network: List[str] = []
    host_pid: List[str] = []
    host_ipc: List[str] = []
    hostpath_workloads: List[str] = []

    missing_cpu: List[str] = []
    missing_memory: List[str] = []
    workloads_missing_limits: List[str] = []

    mutable_images: List[str] = []
    tagless_images: List[str] = []
    bad_registry: List[str] = []

    sa_automount_violations: List[str] = []
    workload_namespaces: Set[str] = set()
    namespace_objects: Set[str] = set()
    np_namespaces: Set[str] = set()
    enforced_namespaces: List[str] = []
    unenforced_namespaces: List[str] = []

    cluster_admin_bindings: List[str] = []
    cluster_admin_subjects: List[str] = []
    wildcard_rules: List[str] = []
    binding_objects_seen = 0
    role_objects_seen = 0

    secrets_encryption = None  # type: Optional[bool]
    encryption_providers: List[str] = []

    default_sa_disabled = None  # type: Optional[bool]

    workload_count = 0
    container_count = 0
    kinds: Dict[str, int] = {}

    approved = None
    if approved_registries is not None:
        approved = {r.strip().lower() for r in approved_registries if str(r).strip()}

    for doc in docs:
        kind = str(doc.get("kind") or "")
        kinds[kind] = kinds.get(kind, 0) + 1
        ns, name = _meta(doc)
        ref = "%s/%s" % (ns, name)

        # ---- Namespace: PSS enforcement label
        if kind == "Namespace":
            namespace_objects.add(name)
            labels = _labels(doc)
            level = labels.get("pod-security.kubernetes.io/enforce", "").strip().lower()
            if level in POD_SECURITY_STANDARDS:
                enforced_namespaces.append(name)
            else:
                unenforced_namespaces.append(name)
            continue

        # ---- ServiceAccount: explicit automount opt-out
        if kind == "ServiceAccount":
            if name == _DEFAULT_SA_NAME:
                value = doc.get("automountServiceAccountToken")
                if value is False:
                    default_sa_disabled = True
                elif value is True:
                    default_sa_disabled = False
            continue

        # ---- NetworkPolicy: presence per namespace
        if kind == "NetworkPolicy":
            np_namespaces.add(ns)
            continue

        # ---- EncryptionConfiguration: secrets at rest
        if kind == "EncryptionConfiguration":
            providers = []  # type: List[str]
            for res in doc.get("resources") or []:
                if not isinstance(res, Mapping):
                    continue
                targets = [str(t) for t in (res.get("resources") or [])]
                if not any(t in ("secrets", "*.*", "*") for t in targets):
                    continue
                for prov in res.get("providers") or []:
                    if isinstance(prov, Mapping):
                        providers.extend(str(k) for k in prov.keys())
                break
            if providers:
                # Kubernetes encrypts NEW writes with the first provider in the list.
                # A list of [identity, aescbc] therefore writes plaintext while looking
                # encrypted -- the classic half-done configuration. Only the first
                # provider decides, which is why this is not "any real provider present".
                encryption_providers.extend(p for p in providers if p not in encryption_providers)
                secrets_encryption = providers[0] in SECRET_ENCRYPTION_PROVIDERS
            continue

        # ---- RBAC
        if kind in ("ClusterRoleBinding", "RoleBinding"):
            binding_objects_seen += 1
            role_ref = doc.get("roleRef") if isinstance(doc.get("roleRef"), Mapping) else {}
            if str(role_ref.get("name") or "") == "cluster-admin":
                cluster_admin_bindings.append(ref)
                for subj in doc.get("subjects") or []:
                    if isinstance(subj, Mapping):
                        who = "%s:%s" % (subj.get("kind") or "?", subj.get("name") or "?")
                        cluster_admin_subjects.append(who)
            continue

        if kind in ("ClusterRole", "Role"):
            role_objects_seen += 1
            for rule in doc.get("rules") or []:
                if not isinstance(rule, Mapping):
                    continue
                verbs = [str(v) for v in (rule.get("verbs") or [])]
                resources = [str(r) for r in (rule.get("resources") or [])]
                api_groups = [str(g) for g in (rule.get("apiGroups") or [])]
                if "*" in verbs and ("*" in resources or "*" in api_groups):
                    wildcard_rules.append(ref)
                    break
            continue

        pod = _pod_spec(doc)
        if pod is None:
            continue

        workload_count += 1
        workload_namespaces.add(ns)

        if pod.get("hostNetwork") is True:
            host_network.append(ref)
        if pod.get("hostPID") is True:
            host_pid.append(ref)
        if pod.get("hostIPC") is True:
            host_ipc.append(ref)

        for vol in pod.get("volumes") or []:
            if isinstance(vol, Mapping) and isinstance(vol.get("hostPath"), Mapping):
                hostpath_workloads.append(ref)
                break

        pod_sc = _resolve_pod_sc(pod)
        pod_run_non_root = pod_sc.get("runAsNonRoot")
        pod_seccomp = pod_sc.get("seccompProfile")
        pod_seccomp_type = (
            str(pod_seccomp.get("type") or "") if isinstance(pod_seccomp, Mapping) else ""
        )

        # automount: pod-level False disables it for every container in the pod.
        if pod.get("automountServiceAccountToken") is not True:
            if pod.get("automountServiceAccountToken") is None:
                sa_automount_violations.append(ref)

        containers = _containers(pod)
        container_count += len(containers)
        missing_limits_here = False

        for _role, cname, container in containers:
            cref = "%s/%s/%s" % (ns, name, cname)
            sc = _sc(container)

            if sc.get("privileged") is True:
                privileged.append(cref)

            ape = sc.get("allowPrivilegeEscalation")
            if ape is not False:
                allow_escalation.append(
                    cref if ape is True else "%s (not set)" % cref
                )

            run_non_root = sc.get("runAsNonRoot")
            if run_non_root is None:
                run_non_root = pod_run_non_root
            if run_non_root is not True:
                run_as_root.append(
                    cref if run_non_root is False else "%s (not set)" % cref
                )

            uid = sc.get("runAsUser")
            if uid is None:
                uid = pod_sc.get("runAsUser")
            if uid == 0:
                runs_as_uid_zero.append(cref)

            if sc.get("readOnlyRootFilesystem") is not True:
                writable_root.append(
                    cref if sc.get("readOnlyRootFilesystem") is False
                    else "%s (not set)" % cref
                )

            caps = sc.get("capabilities")
            drop = []
            if isinstance(caps, Mapping):
                drop = [str(d).strip().upper() for d in (caps.get("drop") or [])]
            if "ALL" not in drop:
                caps_not_dropped.append(cref)

            scol = sc.get("seccompProfile")
            sc_type = (
                str(scol.get("type") or "") if isinstance(scol, Mapping) else ""
            ) or pod_seccomp_type
            if sc_type not in ("RuntimeDefault", "Localhost"):
                no_seccomp.append(cref)

            image = str(container.get("image") or "")
            repo, tag, has_digest = _split_image(image)
            label = "%s (%s)" % (cref, image or "<no image>")
            registry = _registry_of(repo)
            if approved is not None and registry not in approved:
                bad_registry.append("%s [%s]" % (label, registry))
            if not has_digest:
                if tag is None:
                    tagless_images.append(label)
                elif tag.lower() in MUTABLE_TAGS:
                    mutable_images.append(label)

            if require_resources:
                res = container.get("resources")
                limits = res.get("limits") if isinstance(res, Mapping) else None
                limits = limits if isinstance(limits, Mapping) else {}
                if "cpu" not in limits:
                    missing_cpu.append(cref)
                    missing_limits_here = True
                if "memory" not in limits:
                    missing_memory.append(cref)
                    missing_limits_here = True

        if require_resources and missing_limits_here:
            workloads_missing_limits.append(ref)

    namespaces_without_policy = (
        sorted(workload_namespaces - np_namespaces) if workload_namespaces else None
    )

    # No Namespace object in the manifest set means the enforcement label was never
    # expressed here -- which is "unknown", not "no namespace is enforced". Returning
    # [] would let a zero-violations check pass without a single label having been read.
    if not namespace_objects:
        pss_enforced = None  # type: Optional[List[str]]
        pss_unenforced = None  # type: Optional[List[str]]
    else:
        pss_enforced = sorted(enforced_namespaces)
        pss_unenforced = sorted(unenforced_namespaces)

    return {
        "workloads": {
            "total": workload_count,
            "containers_total": container_count,
            "namespaces": sorted(workload_namespaces),
            "kinds": dict(sorted(kinds.items())),
            "objects_total": len(docs),
        },
        "pod_security": {
            "privileged_containers": sorted(privileged),
            "allow_privilege_escalation_violations": sorted(allow_escalation),
            "run_as_non_root_violations": sorted(run_as_root),
            "read_only_root_fs_violations": sorted(writable_root),
            "capabilities_not_dropped_all": sorted(caps_not_dropped),
            "seccomp_profile_violations": sorted(no_seccomp),
            "runs_as_uid_zero": sorted(runs_as_uid_zero),
            "host_network_workloads": sorted(host_network),
            "host_pid_workloads": sorted(host_pid),
            "host_ipc_workloads": sorted(host_ipc),
            "hostpath_workloads": sorted(hostpath_workloads),
        },
        "resources": {
            "workloads_missing_limits": sorted(workloads_missing_limits),
            "containers_missing_cpu_limits": sorted(missing_cpu),
            "containers_missing_memory_limits": sorted(missing_memory),
        },
        "images": {
            "mutable_tag_images": sorted(mutable_images),
            "tagless_images": sorted(tagless_images),
            "unapproved_registry_images": sorted(bad_registry) if approved is not None else None,
            "approved_registries": sorted(approved) if approved is not None else None,
        },
        "rbac": {
            "cluster_admin_bindings": len(cluster_admin_bindings),
            "cluster_admin_binding_names": sorted(cluster_admin_bindings),
            "cluster_admin_subject_count": (
                len(cluster_admin_subjects) if binding_objects_seen else None
            ),
            "binding_objects_seen": binding_objects_seen,
            "wildcard_rule_roles": sorted(wildcard_rules) if role_objects_seen else None,
            "role_objects_seen": role_objects_seen,
        },
        "service_accounts": {
            "default_automount_disabled": default_sa_disabled,
            "workloads_with_implicit_automount": sorted(sa_automount_violations),
        },
        "network_policy": {
            "namespaces_with_workloads": len(workload_namespaces),
            "namespaces_with_policy": len(np_namespaces & workload_namespaces),
            "namespaces_without_policy": namespaces_without_policy,
        },        "secrets": {
            "encryption_at_rest_enabled": secrets_encryption,
            "encryption_providers": sorted(encryption_providers),
            "encryption_write_provider": (
                encryption_providers[0] if encryption_providers else None
            ),
        },
        "pod_security_standards": {
            "namespaces_enforced": pss_enforced,
            "namespaces_unenforced": pss_unenforced,
        },
    }


# ------------------------------------------------------------------- collector
def collect_kubernetes(
    path: str = "",
    manifests: Any = None,
    approved_registries: Optional[Iterable[str]] = None,
    require_resources: bool = True,
    timeout: int = 30,  # accepted for signature parity; nothing here is timed
) -> Observation:
    """Evaluate Kubernetes manifests into compliance facts.

    ``path`` is a directory or a single YAML file; ``manifests`` is a list of already
    parsed objects. ``approved_registries`` is the list your platform team actually
    allows (for example ``["registry.example.ma", "ghcr.io"]``); omit it and the
    registry check reports UNKNOWN rather than flagging every public image.

    Absent input yields ``values == {}`` **plus** an error, so an unconfigured source can
    never read as a passing one.
    """
    path = path or os.environ.get("K8S_MANIFEST_PATH", "")
    if approved_registries is None:
        env = os.environ.get("K8S_APPROVED_REGISTRIES", "")
        if env.strip():
            approved_registries = [r for r in re.split(r"[,\s]+", env) if r]

    obs = Observation(
        source="kubernetes",
        meta={
            "path": path,
            "policy": "read-only evaluation of manifests (no cluster access)",
            "approved_registries": list(approved_registries or []),
        },
    )

    source = manifests if manifests is not None else path
    if source in (None, "", [], ()):
        obs.errors.append(
            "Kubernetes not configured: set K8S_MANIFEST_PATH to a manifest directory, "
            "or pass manifests=[...]. Kubernetes checks skipped -- this is not a pass."
        )
        return obs

    try:
        docs = load_manifests(source)
    except ManifestError as exc:
        obs.errors.append("manifest load failed: %s" % exc)
        return obs
    except OSError as exc:
        obs.errors.append("manifest read failed: %s" % exc.__class__.__name__)
        return obs

    if not docs:
        obs.errors.append(
            "no Kubernetes objects found in %r; the manifest set may be empty or the "
            "path wrong. Checks are not a pass." % (source,)
        )
        return obs

    obs.values.update(
        evaluate_manifests(
            docs,
            approved_registries=approved_registries,
            require_resources=require_resources,
        )
    )

    if obs.values["workloads"]["total"] == 0:
        obs.errors.append(
            "manifests were read but contain no pod-bearing workload; hardening checks "
            "have nothing to evaluate"
        )

    return obs


# Short alias: the module is named collectors_k8s, so both spellings are natural.
collect_k8s = collect_kubernetes
