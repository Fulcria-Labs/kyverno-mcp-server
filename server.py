"""Kyverno MCP Server - AI-powered Kubernetes policy management via MCP.

Exposes Kyverno policy operations as MCP tools for use with kagent or any
MCP-compatible AI agent. Enables natural-language policy management,
troubleshooting, and compliance reporting.
"""

import json
import logging
import os
from typing import Any

from fastmcp import FastMCP
from kubernetes import client, config

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("kyverno-mcp")

mcp = FastMCP("Kyverno MCP Server")

# Kyverno CRD API group
KYVERNO_GROUP = "kyverno.io"
KYVERNO_V1 = "v1"
KYVERNO_V2 = "v2"
REPORTS_GROUP = "wgpolicyk8s.io"
REPORTS_V1 = "v1beta1"


def get_k8s_clients():
    """Initialize Kubernetes clients."""
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()
    return client.CustomObjectsApi(), client.CoreV1Api()


def safe_json(obj: Any) -> str:
    """Safely serialize to JSON, handling non-serializable types."""
    try:
        return json.dumps(obj, indent=2, default=str)
    except Exception:
        return str(obj)


@mcp.tool()
def list_policies(namespace: str = "") -> str:
    """List Kyverno policies. If namespace is empty, lists ClusterPolicies.
    If namespace is provided, lists namespace-scoped policies.

    Args:
        namespace: Kubernetes namespace (empty for cluster-wide policies)
    """
    custom_api, _ = get_k8s_clients()
    try:
        if namespace:
            result = custom_api.list_namespaced_custom_object(
                group=KYVERNO_GROUP,
                version=KYVERNO_V1,
                namespace=namespace,
                plural="policies",
            )
        else:
            result = custom_api.list_cluster_custom_object(
                group=KYVERNO_GROUP,
                version=KYVERNO_V1,
                plural="clusterpolicies",
            )

        policies = []
        for item in result.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})
            rules = spec.get("rules", [])
            policies.append({
                "name": meta.get("name"),
                "namespace": meta.get("namespace", "cluster-wide"),
                "background": spec.get("background", True),
                "validationFailureAction": spec.get("validationFailureAction", "Audit"),
                "rules": len(rules),
                "rule_names": [r.get("name", "unnamed") for r in rules],
                "ready": status.get("ready", False),
                "conditions": [
                    {"type": c.get("type"), "status": c.get("status")}
                    for c in status.get("conditions", [])
                ],
            })

        scope = f"namespace '{namespace}'" if namespace else "cluster-wide"
        return f"Found {len(policies)} Kyverno policies ({scope}):\n\n{safe_json(policies)}"
    except client.ApiException as e:
        if e.status == 404:
            return "Kyverno CRDs not found. Is Kyverno installed in the cluster?"
        return f"API error: {e.reason} (status {e.status})"


@mcp.tool()
def get_policy(name: str, namespace: str = "") -> str:
    """Get detailed information about a specific Kyverno policy.

    Args:
        name: Policy name
        namespace: Namespace (empty for ClusterPolicy)
    """
    custom_api, _ = get_k8s_clients()
    try:
        if namespace:
            result = custom_api.get_namespaced_custom_object(
                group=KYVERNO_GROUP,
                version=KYVERNO_V1,
                namespace=namespace,
                plural="policies",
                name=name,
            )
        else:
            result = custom_api.get_cluster_custom_object(
                group=KYVERNO_GROUP,
                version=KYVERNO_V1,
                plural="clusterpolicies",
                name=name,
            )

        spec = result.get("spec", {})
        status = result.get("status", {})
        rules = spec.get("rules", [])

        rule_details = []
        for rule in rules:
            detail = {
                "name": rule.get("name", "unnamed"),
                "match": rule.get("match", {}),
                "exclude": rule.get("exclude"),
            }
            if "validate" in rule:
                detail["type"] = "validate"
                detail["message"] = rule["validate"].get("message", "")
                detail["pattern"] = rule["validate"].get("pattern")
                detail["anyPattern"] = rule["validate"].get("anyPattern")
                detail["deny"] = rule["validate"].get("deny")
            elif "mutate" in rule:
                detail["type"] = "mutate"
                detail["patchStrategicMerge"] = rule["mutate"].get("patchStrategicMerge")
                detail["patchesJson6902"] = rule["mutate"].get("patchesJson6902")
            elif "generate" in rule:
                detail["type"] = "generate"
                detail["generateExisting"] = rule["generate"].get("generateExisting", False)
                detail["kind"] = rule["generate"].get("kind")
            elif "verifyImages" in rule:
                detail["type"] = "verifyImages"
                detail["imageCount"] = len(rule.get("verifyImages", []))
            rule_details.append(detail)

        summary = {
            "name": result["metadata"]["name"],
            "namespace": result["metadata"].get("namespace", "cluster-wide"),
            "validationFailureAction": spec.get("validationFailureAction", "Audit"),
            "background": spec.get("background", True),
            "webhookTimeoutSeconds": spec.get("webhookTimeoutSeconds"),
            "failurePolicy": spec.get("failurePolicy"),
            "rules": rule_details,
            "status": {
                "ready": status.get("ready", False),
                "rulecount": status.get("rulecount", {}),
                "conditions": status.get("conditions", []),
            },
            "annotations": result["metadata"].get("annotations", {}),
        }
        return safe_json(summary)
    except client.ApiException as e:
        if e.status == 404:
            scope = f"namespace '{namespace}'" if namespace else "cluster"
            return f"Policy '{name}' not found in {scope}."
        return f"API error: {e.reason} (status {e.status})"


@mcp.tool()
def list_policy_reports(namespace: str = "") -> str:
    """List Kyverno policy reports showing compliance status.
    If namespace is empty, lists ClusterPolicyReports.

    Args:
        namespace: Kubernetes namespace (empty for cluster-wide reports)
    """
    custom_api, _ = get_k8s_clients()
    try:
        if namespace:
            result = custom_api.list_namespaced_custom_object(
                group=REPORTS_GROUP,
                version=REPORTS_V1,
                namespace=namespace,
                plural="policyreports",
            )
        else:
            result = custom_api.list_cluster_custom_object(
                group=REPORTS_GROUP,
                version=REPORTS_V1,
                plural="clusterpolicyreports",
            )

        reports = []
        for item in result.get("items", []):
            summary = item.get("summary", {})
            reports.append({
                "name": item["metadata"]["name"],
                "namespace": item["metadata"].get("namespace", "cluster-wide"),
                "pass": summary.get("pass", 0),
                "fail": summary.get("fail", 0),
                "warn": summary.get("warn", 0),
                "error": summary.get("error", 0),
                "skip": summary.get("skip", 0),
                "total_results": len(item.get("results", [])),
            })

        scope = f"namespace '{namespace}'" if namespace else "cluster-wide"
        return f"Found {len(reports)} policy reports ({scope}):\n\n{safe_json(reports)}"
    except client.ApiException as e:
        if e.status == 404:
            return "Policy report CRDs not found. Ensure Kyverno is installed with reporting enabled."
        return f"API error: {e.reason} (status {e.status})"


@mcp.tool()
def get_policy_violations(namespace: str = "", policy_name: str = "") -> str:
    """Get policy violations (failed results) from policy reports.

    Args:
        namespace: Filter by namespace (empty for all)
        policy_name: Filter by policy name (empty for all policies)
    """
    custom_api, _ = get_k8s_clients()
    violations = []

    try:
        # Get both cluster and namespaced reports
        sources = []
        if not namespace:
            try:
                cluster_reports = custom_api.list_cluster_custom_object(
                    group=REPORTS_GROUP,
                    version=REPORTS_V1,
                    plural="clusterpolicyreports",
                )
                sources.extend(cluster_reports.get("items", []))
            except client.ApiException:
                pass

        # Get namespaced reports
        try:
            if namespace:
                ns_reports = custom_api.list_namespaced_custom_object(
                    group=REPORTS_GROUP,
                    version=REPORTS_V1,
                    namespace=namespace,
                    plural="policyreports",
                )
            else:
                ns_reports = custom_api.list_cluster_custom_object(
                    group=REPORTS_GROUP,
                    version=REPORTS_V1,
                    plural="policyreports",
                )
            sources.extend(ns_reports.get("items", []))
        except client.ApiException:
            pass

        for report in sources:
            for result in report.get("results", []):
                if result.get("result") != "fail":
                    continue
                if policy_name and result.get("policy") != policy_name:
                    continue

                resources = result.get("resources", [])
                for res in resources:
                    violations.append({
                        "policy": result.get("policy", "unknown"),
                        "rule": result.get("rule", "unknown"),
                        "message": result.get("message", ""),
                        "severity": result.get("severity", "medium"),
                        "resource": {
                            "kind": res.get("kind"),
                            "name": res.get("name"),
                            "namespace": res.get("namespace"),
                        },
                        "timestamp": result.get("timestamp"),
                    })

        if not violations:
            filters = []
            if namespace:
                filters.append(f"namespace='{namespace}'")
            if policy_name:
                filters.append(f"policy='{policy_name}'")
            filter_str = f" (filters: {', '.join(filters)})" if filters else ""
            return f"No policy violations found{filter_str}. The cluster is compliant!"

        return f"Found {len(violations)} policy violations:\n\n{safe_json(violations)}"
    except Exception as e:
        return f"Error fetching violations: {str(e)}"


@mcp.tool()
def check_resource_compliance(
    kind: str,
    name: str,
    namespace: str = "default",
) -> str:
    """Check if a specific Kubernetes resource is compliant with all policies.

    Args:
        kind: Resource kind (e.g., Pod, Deployment, Service)
        name: Resource name
        namespace: Resource namespace
    """
    custom_api, core_api = get_k8s_clients()
    results = []

    try:
        # Get namespaced policy reports
        try:
            reports = custom_api.list_namespaced_custom_object(
                group=REPORTS_GROUP,
                version=REPORTS_V1,
                namespace=namespace,
                plural="policyreports",
            )
            for report in reports.get("items", []):
                for result in report.get("results", []):
                    for res in result.get("resources", []):
                        if res.get("kind") == kind and res.get("name") == name:
                            results.append({
                                "policy": result.get("policy"),
                                "rule": result.get("rule"),
                                "result": result.get("result"),
                                "message": result.get("message", ""),
                                "severity": result.get("severity"),
                            })
        except client.ApiException:
            pass

        # Also check cluster policy reports
        try:
            cluster_reports = custom_api.list_cluster_custom_object(
                group=REPORTS_GROUP,
                version=REPORTS_V1,
                plural="clusterpolicyreports",
            )
            for report in cluster_reports.get("items", []):
                for result in report.get("results", []):
                    for res in result.get("resources", []):
                        if (res.get("kind") == kind and
                            res.get("name") == name and
                            res.get("namespace", "") == namespace):
                            results.append({
                                "policy": result.get("policy"),
                                "rule": result.get("rule"),
                                "result": result.get("result"),
                                "message": result.get("message", ""),
                                "severity": result.get("severity"),
                            })
        except client.ApiException:
            pass

        if not results:
            return (
                f"No policy results found for {kind}/{name} in namespace '{namespace}'. "
                "This could mean the resource doesn't exist, or no policies match it."
            )

        passed = sum(1 for r in results if r["result"] == "pass")
        failed = sum(1 for r in results if r["result"] == "fail")
        compliant = failed == 0

        summary = {
            "resource": f"{kind}/{name}",
            "namespace": namespace,
            "compliant": compliant,
            "passed": passed,
            "failed": failed,
            "total_checks": len(results),
            "details": results,
        }
        status = "COMPLIANT" if compliant else "NON-COMPLIANT"
        return f"Resource {kind}/{name} is {status}:\n\n{safe_json(summary)}"
    except Exception as e:
        return f"Error checking compliance: {str(e)}"


@mcp.tool()
def generate_policy(
    policy_type: str,
    resource_kind: str = "Pod",
    description: str = "",
) -> str:
    """Generate a Kyverno policy template based on common patterns.

    Args:
        policy_type: Type of policy. One of: require-labels, require-resource-limits,
            disallow-privileged, require-probes, disallow-latest-tag, restrict-host-namespaces,
            require-run-as-non-root, disallow-host-path
        resource_kind: Kubernetes resource kind to target (default: Pod)
        description: Optional description of what the policy should do
    """
    templates = {
        "require-labels": {
            "name": "require-labels",
            "spec": {
                "validationFailureAction": "Audit",
                "background": True,
                "rules": [{
                    "name": "check-labels",
                    "match": {"any": [{"resources": {"kinds": [resource_kind]}}]},
                    "validate": {
                        "message": f"The label 'app.kubernetes.io/name' is required on {resource_kind} resources.",
                        "pattern": {
                            "metadata": {
                                "labels": {
                                    "app.kubernetes.io/name": "?*"
                                }
                            }
                        }
                    }
                }]
            }
        },
        "require-resource-limits": {
            "name": "require-resource-limits",
            "spec": {
                "validationFailureAction": "Audit",
                "background": True,
                "rules": [{
                    "name": "check-resource-limits",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "CPU and memory resource limits are required.",
                        "pattern": {
                            "spec": {
                                "containers": [{
                                    "resources": {
                                        "limits": {
                                            "memory": "?*",
                                            "cpu": "?*"
                                        }
                                    }
                                }]
                            }
                        }
                    }
                }]
            }
        },
        "disallow-privileged": {
            "name": "disallow-privileged-containers",
            "spec": {
                "validationFailureAction": "Enforce",
                "background": True,
                "rules": [{
                    "name": "deny-privileged",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "Privileged containers are not allowed.",
                        "pattern": {
                            "spec": {
                                "containers": [{
                                    "securityContext": {
                                        "privileged": "!true"
                                    }
                                }]
                            }
                        }
                    }
                }]
            }
        },
        "require-probes": {
            "name": "require-probes",
            "spec": {
                "validationFailureAction": "Audit",
                "background": True,
                "rules": [{
                    "name": "check-probes",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "Liveness and readiness probes are required.",
                        "pattern": {
                            "spec": {
                                "containers": [{
                                    "livenessProbe": {"?*": "?*"},
                                    "readinessProbe": {"?*": "?*"}
                                }]
                            }
                        }
                    }
                }]
            }
        },
        "disallow-latest-tag": {
            "name": "disallow-latest-tag",
            "spec": {
                "validationFailureAction": "Audit",
                "background": True,
                "rules": [{
                    "name": "check-image-tag",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "Using 'latest' image tag is not allowed. Specify a specific version tag.",
                        "pattern": {
                            "spec": {
                                "containers": [{
                                    "image": "!*:latest"
                                }]
                            }
                        }
                    }
                }]
            }
        },
        "restrict-host-namespaces": {
            "name": "restrict-host-namespaces",
            "spec": {
                "validationFailureAction": "Enforce",
                "background": True,
                "rules": [{
                    "name": "deny-host-namespaces",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "Host namespaces (hostNetwork, hostPID, hostIPC) are not allowed.",
                        "pattern": {
                            "spec": {
                                "=(hostNetwork)": False,
                                "=(hostPID)": False,
                                "=(hostIPC)": False,
                            }
                        }
                    }
                }]
            }
        },
        "require-run-as-non-root": {
            "name": "require-run-as-non-root",
            "spec": {
                "validationFailureAction": "Audit",
                "background": True,
                "rules": [{
                    "name": "check-run-as-non-root",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "Containers must run as non-root.",
                        "pattern": {
                            "spec": {
                                "containers": [{
                                    "securityContext": {
                                        "runAsNonRoot": True
                                    }
                                }]
                            }
                        }
                    }
                }]
            }
        },
        "disallow-host-path": {
            "name": "disallow-host-path",
            "spec": {
                "validationFailureAction": "Enforce",
                "background": True,
                "rules": [{
                    "name": "deny-host-path",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "HostPath volumes are not allowed.",
                        "deny": {
                            "conditions": {
                                "any": [{
                                    "key": "{{ request.object.spec.volumes[].hostPath | length(@) }}",
                                    "operator": "GreaterThan",
                                    "value": 0,
                                }]
                            }
                        }
                    }
                }]
            }
        },
    }

    if policy_type not in templates:
        available = ", ".join(sorted(templates.keys()))
        return f"Unknown policy type '{policy_type}'. Available types: {available}"

    template = templates[policy_type]
    policy = {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {
            "name": template["name"],
            "annotations": {
                "policies.kyverno.io/title": template["name"].replace("-", " ").title(),
                "policies.kyverno.io/description": description or f"Auto-generated {policy_type} policy",
                "policies.kyverno.io/category": "Best Practices",
            }
        },
        "spec": template["spec"],
    }

    yaml_output = _to_yaml(policy)
    return f"Generated Kyverno ClusterPolicy for '{policy_type}':\n\n```yaml\n{yaml_output}\n```\n\nApply with: `kubectl apply -f <filename>.yaml`"


def _to_yaml(obj: dict, indent: int = 0) -> str:
    """Simple dict-to-YAML converter (avoids PyYAML dependency for simple cases)."""
    try:
        import yaml
        return yaml.dump(obj, default_flow_style=False, sort_keys=False)
    except ImportError:
        return json.dumps(obj, indent=2)


@mcp.tool()
def explain_policy(name: str, namespace: str = "") -> str:
    """Get a human-readable explanation of what a Kyverno policy does.

    Args:
        name: Policy name
        namespace: Namespace (empty for ClusterPolicy)
    """
    custom_api, _ = get_k8s_clients()
    try:
        if namespace:
            result = custom_api.get_namespaced_custom_object(
                group=KYVERNO_GROUP,
                version=KYVERNO_V1,
                namespace=namespace,
                plural="policies",
                name=name,
            )
        else:
            result = custom_api.get_cluster_custom_object(
                group=KYVERNO_GROUP,
                version=KYVERNO_V1,
                plural="clusterpolicies",
                name=name,
            )

        spec = result.get("spec", {})
        annotations = result.get("metadata", {}).get("annotations", {})
        rules = spec.get("rules", [])
        action = spec.get("validationFailureAction", "Audit")

        explanation_parts = []
        explanation_parts.append(f"**Policy: {name}**")

        title = annotations.get("policies.kyverno.io/title", "")
        if title:
            explanation_parts.append(f"Title: {title}")

        desc = annotations.get("policies.kyverno.io/description", "")
        if desc:
            explanation_parts.append(f"Description: {desc}")

        explanation_parts.append(f"Mode: **{action}** ({'blocks non-compliant resources' if action == 'Enforce' else 'reports violations without blocking'})")
        explanation_parts.append(f"Background scanning: {'enabled' if spec.get('background', True) else 'disabled'}")
        explanation_parts.append(f"\nThis policy has {len(rules)} rule(s):\n")

        for i, rule in enumerate(rules, 1):
            rule_name = rule.get("name", f"Rule {i}")
            explanation_parts.append(f"### Rule {i}: {rule_name}")

            match = rule.get("match", {})
            match_any = match.get("any", [])
            for m in match_any:
                kinds = m.get("resources", {}).get("kinds", [])
                if kinds:
                    explanation_parts.append(f"- Applies to: {', '.join(kinds)}")

            if "validate" in rule:
                validate = rule["validate"]
                msg = validate.get("message", "No message specified")
                explanation_parts.append(f"- Type: **Validation**")
                explanation_parts.append(f"- Message: {msg}")
                if validate.get("pattern"):
                    explanation_parts.append("- Checks a specific pattern match")
                if validate.get("deny"):
                    explanation_parts.append("- Uses deny conditions")
            elif "mutate" in rule:
                explanation_parts.append(f"- Type: **Mutation** (automatically modifies resources)")
            elif "generate" in rule:
                gen = rule["generate"]
                explanation_parts.append(f"- Type: **Generation** (creates {gen.get('kind', 'resources')} automatically)")
            elif "verifyImages" in rule:
                explanation_parts.append("- Type: **Image Verification** (validates container image signatures)")

            exclude = rule.get("exclude")
            if exclude:
                explanation_parts.append(f"- Has exclusions defined")

            explanation_parts.append("")

        return "\n".join(explanation_parts)
    except client.ApiException as e:
        if e.status == 404:
            return f"Policy '{name}' not found."
        return f"API error: {e.reason}"


@mcp.tool()
def get_compliance_summary() -> str:
    """Get an overall compliance summary across all namespaces.
    Shows pass/fail counts per namespace and overall compliance percentage.
    """
    custom_api, core_api = get_k8s_clients()
    namespace_stats = {}
    total_pass = 0
    total_fail = 0
    total_warn = 0

    try:
        # Cluster policy reports
        try:
            cluster_reports = custom_api.list_cluster_custom_object(
                group=REPORTS_GROUP,
                version=REPORTS_V1,
                plural="clusterpolicyreports",
            )
            for report in cluster_reports.get("items", []):
                summary = report.get("summary", {})
                namespace_stats["cluster-wide"] = {
                    "pass": summary.get("pass", 0),
                    "fail": summary.get("fail", 0),
                    "warn": summary.get("warn", 0),
                }
                total_pass += summary.get("pass", 0)
                total_fail += summary.get("fail", 0)
                total_warn += summary.get("warn", 0)
        except client.ApiException:
            pass

        # Namespaced reports across all namespaces
        try:
            ns_reports = custom_api.list_cluster_custom_object(
                group=REPORTS_GROUP,
                version=REPORTS_V1,
                plural="policyreports",
            )
            for report in ns_reports.get("items", []):
                ns = report["metadata"].get("namespace", "unknown")
                summary = report.get("summary", {})
                if ns not in namespace_stats:
                    namespace_stats[ns] = {"pass": 0, "fail": 0, "warn": 0}
                namespace_stats[ns]["pass"] += summary.get("pass", 0)
                namespace_stats[ns]["fail"] += summary.get("fail", 0)
                namespace_stats[ns]["warn"] += summary.get("warn", 0)
                total_pass += summary.get("pass", 0)
                total_fail += summary.get("fail", 0)
                total_warn += summary.get("warn", 0)
        except client.ApiException:
            pass

        total = total_pass + total_fail
        compliance_pct = (total_pass / total * 100) if total > 0 else 100.0

        result = {
            "overall_compliance": f"{compliance_pct:.1f}%",
            "total_pass": total_pass,
            "total_fail": total_fail,
            "total_warn": total_warn,
            "namespaces": namespace_stats,
        }
        return f"Kyverno Compliance Summary:\n\n{safe_json(result)}"
    except Exception as e:
        return f"Error generating compliance summary: {str(e)}"


if __name__ == "__main__":
    port = int(os.environ.get("MCP_PORT", "8089"))
    host = os.environ.get("MCP_HOST", "0.0.0.0")
    logger.info(f"Starting Kyverno MCP Server on {host}:{port}")
    import asyncio
    asyncio.run(mcp.run_http_async(transport="sse", host=host, port=port))
