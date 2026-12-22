---
title: Documentation
description: "Documentation for Drop, a rootless Linux sandbox for developers: installation, running, configuration, firewall, gVisor and a Claude Code coding agent tour."
weight: 1
---

{{< cards >}}
  {{< card link="sandbox-overview" title="Sandbox overview" subtitle="How Drop works, what is isolated, filesystem layout, limitations" >}}
  {{< card link="installation" title="Installation" subtitle="Install Drop from release binaries or build from source" >}}
  {{< card link="running" title="Running" subtitle="Create, enter and remove Drop environments" >}}
  {{< card link="configuration" title="Configuration" subtitle="Configure which files, env vars and localhost services the sandbox can access" >}}
  {{< card link="firewall" title="Firewall" subtitle="Filter outgoing connections and DNS queries with rules and interactive prompts" >}}
  {{< card link="gvisor" title="gVisor" subtitle="Optionally use the gVisor user-space kernel as an extra isolation layer" >}}
  {{< card link="environment-variables" title="Environment variables" subtitle="Variables Drop reads and sets" >}}
  {{< card link="tour" title="Tour: sandboxing Claude Code" subtitle="A walkthrough demonstrating the key commands and concepts" >}}
{{< /cards >}}
