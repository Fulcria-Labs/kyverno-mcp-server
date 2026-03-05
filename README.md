# Kyverno MCP Server

An MCP (Model Context Protocol) server that exposes [Kyverno](https://kyverno.io/) policy management operations for AI agents. Built for use with [kagent](https://kagent.dev/) and any MCP-compatible agent framework.

## What It Does

This server lets AI agents manage Kubernetes security policies through natural language:

- **List policies** - View all ClusterPolicies and namespace-scoped policies
- **Inspect policies** - Get detailed rule configurations
- **Explain policies** - Human-readable explanations of what policies enforce
- **Check compliance** - View pass/fail reports per namespace
- **Find violations** - Identify non-compliant resources with details
- **Generate policies** - Create common policy templates (require labels, disallow privileged, etc.)
- **Compliance summary** - Cluster-wide compliance percentage and breakdown

## Quick Start

### Standalone

```bash
pip install fastmcp kubernetes pyyaml
python server.py
```

The server starts on port 8089 (configurable via `MCP_PORT` env var).

### Docker

```bash
docker build -t kyverno-mcp-server .
docker run -p 8089:8089 kyverno-mcp-server
```

### With kagent on Kubernetes

1. Deploy the MCP server:
```bash
kubectl apply -f k8s/deploy-kyverno-mcp-server.yaml
```

2. Register with kagent:
```bash
kubectl apply -f k8s/kyverno-remote-mcpserver.yaml
```

3. Create the Kyverno agent:
```bash
kubectl apply -f k8s/kyverno-agent.yaml
```

## Available Tools

| Tool | Description |
|------|-------------|
| `list_policies` | List Kyverno ClusterPolicies or namespace-scoped policies |
| `get_policy` | Get detailed information about a specific policy |
| `explain_policy` | Get a human-readable explanation of what a policy does |
| `list_policy_reports` | List policy reports showing compliance status |
| `get_policy_violations` | Get failed results from policy reports |
| `check_resource_compliance` | Check if a specific resource is compliant |
| `generate_policy` | Generate common policy templates |
| `get_compliance_summary` | Overall compliance summary across all namespaces |

## Policy Templates

The `generate_policy` tool supports these templates:

- `require-labels` - Require standard Kubernetes labels
- `require-resource-limits` - Require CPU and memory limits
- `disallow-privileged` - Block privileged containers
- `require-probes` - Require liveness and readiness probes
- `disallow-latest-tag` - Block the `latest` image tag
- `restrict-host-namespaces` - Block hostNetwork/hostPID/hostIPC
- `require-run-as-non-root` - Require non-root containers
- `disallow-host-path` - Block hostPath volumes

## Requirements

- Python 3.10+
- Kubernetes cluster with Kyverno installed
- `kubeconfig` access to the cluster (or in-cluster service account)

## Architecture

```
kagent UI / CLI
      |
      v
  kagent Agent (kyverno-agent)
      |
      v (MCP protocol over SSE)
  Kyverno MCP Server
      |
      v (Kubernetes API)
  Kyverno CRDs + Policy Reports
```

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MCP_PORT` | `8089` | Server port |
| `MCP_HOST` | `0.0.0.0` | Server bind address |

## MCP AI Hackathon

This project is a submission for the [MCP AI Hackathon](https://aihackathon.dev/) Track 3: Building Cool Agents with kagent.

## License

Apache 2.0
