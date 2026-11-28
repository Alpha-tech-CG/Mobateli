/**
 * Kubernetes admission policies (extension plateforme §4.5 phase D): the
 * Kubernetes rules CodeGate checks in pull requests (analysis/iac.ts), as
 * Kyverno ClusterPolicies the cluster enforces at admission. The same rule
 * then holds in the repository and in the cluster. Kyverno generates the
 * equivalent rules for Deployments, StatefulSets, Jobs… from the Pod rule.
 *
 * Default mode is Audit (reports only): switching to Enforce rejects
 * workloads, so it is the team's decision after reviewing the reports.
 */

export type AdmissionMode = "Audit" | "Enforce";

interface PolicySpec {
  name: string;
  rule: string;
  title: string;
  severity: "low" | "medium" | "high";
  description: string;
  /** YAML of `spec.rules`, indented by 4 spaces. */
  rules: string;
}

const POD = `      match:
        any:
          - resources:
              kinds:
                - Pod`;

const sp = (n: number) => " ".repeat(n);

/** The same securityContext field on every container list, at `indent`. */
const eachContainer = (field: string, optional: boolean, indent = 12) =>
  ["=(ephemeralContainers)", "=(initContainers)", "containers"]
    .map((key) => `${sp(indent)}${key}:\n${sp(indent + 2)}- ${optional ? "=(securityContext)" : "securityContext"}:\n${sp(indent + 6)}${field}`)
    .join("\n");

const POLICIES: PolicySpec[] = [
  {
    name: "codegate-disallow-privileged-containers",
    rule: "K8S_PRIVILEGED_CONTAINER",
    title: "Conteneurs privilégiés interdits",
    severity: "high",
    description: "Un conteneur privilégié a accès à tous les périphériques de l'hôte : une évasion donne la machine.",
    rules: `    - name: privileged-containers
${POD}
      validate:
        message: "Conteneur privilégié refusé (CodeGate K8S_PRIVILEGED_CONTAINER) : retirez securityContext.privileged."
        pattern:
          spec:
${eachContainer('=(privileged): "false"', true)}`,
  },
  {
    name: "codegate-disallow-privilege-escalation",
    rule: "K8S_ALLOW_PRIVILEGE_ESCALATION",
    title: "Élévation de privilèges interdite",
    severity: "medium",
    description: "allowPrivilegeEscalation doit valoir false pour qu'un processus ne gagne pas plus de droits que son parent.",
    rules: `    - name: privilege-escalation
${POD}
      validate:
        message: "Fixez securityContext.allowPrivilegeEscalation à false (CodeGate K8S_ALLOW_PRIVILEGE_ESCALATION)."
        pattern:
          spec:
${eachContainer('allowPrivilegeEscalation: "false"', false)}`,
  },
  {
    name: "codegate-disallow-host-namespaces",
    rule: "K8S_HOST_NAMESPACE",
    title: "Espaces de noms de l'hôte interdits",
    severity: "high",
    description: "hostNetwork, hostPID et hostIPC exposent le réseau et les processus de la machine au pod.",
    rules: `    - name: host-namespaces
${POD}
      validate:
        message: "hostNetwork, hostPID et hostIPC doivent être absents ou false (CodeGate K8S_HOST_NAMESPACE)."
        pattern:
          spec:
            =(hostPID): "false"
            =(hostIPC): "false"
            =(hostNetwork): "false"`,
  },
  {
    name: "codegate-disallow-host-path",
    rule: "K8S_HOSTPATH_MOUNT",
    title: "Volumes hostPath interdits",
    severity: "high",
    description: "Un volume hostPath donne au pod un accès direct au système de fichiers de la machine.",
    rules: `    - name: host-path
${POD}
      validate:
        message: "Volume hostPath refusé (CodeGate K8S_HOSTPATH_MOUNT) : utilisez un PersistentVolumeClaim."
        pattern:
          spec:
            =(volumes):
              - X(hostPath): "null"`,
  },
  {
    name: "codegate-require-run-as-non-root",
    rule: "K8S_RUN_AS_ROOT",
    title: "Exécution en tant que root interdite",
    severity: "medium",
    description: "runAsNonRoot: true au niveau du pod ou de chaque conteneur.",
    rules: `    - name: run-as-non-root
${POD}
      validate:
        message: "Fixez runAsNonRoot: true au niveau du pod ou de chaque conteneur (CodeGate K8S_RUN_AS_ROOT)."
        anyPattern:
          - spec:
              securityContext:
                runAsNonRoot: true
${eachContainer("=(runAsNonRoot): true", true, 14)}
          - spec:
${eachContainer("runAsNonRoot: true", false, 14)}`,
  },
  {
    name: "codegate-disallow-latest-tag",
    rule: "K8S_UNPINNED_IMAGE",
    title: "Images non épinglées interdites",
    severity: "low",
    description: "Une image sans étiquette ou en :latest change sans revue : épinglez une version (ou un condensat).",
    rules: `    - name: require-image-tag
${POD}
      validate:
        message: "Indiquez une étiquette d'image (CodeGate K8S_UNPINNED_IMAGE)."
        pattern:
          spec:
            containers:
              - image: "*:*"
    - name: disallow-latest
${POD}
      validate:
        message: "L'étiquette :latest est refusée (CodeGate K8S_UNPINNED_IMAGE) : épinglez une version."
        pattern:
          spec:
            containers:
              - image: "!*:latest"`,
  },
];

export const ADMISSION_RULES = POLICIES.map((p) => ({ name: p.name, rule: p.rule, title: p.title, severity: p.severity }));

export function admissionPolicies(mode: AdmissionMode = "Audit"): string {
  const header = `# Politiques d'admission Kubernetes générées par CodeGate (Kyverno ≥ 1.10).
# Mode ${mode}${mode === "Audit" ? " : les violations sont signalées (PolicyReport), rien n'est refusé." : " : les charges non conformes sont REFUSÉES à l'admission."}
# kubectl apply -f codegate-kyverno.yaml
`;
  return (
    header +
    POLICIES.map(
      (p) => `---
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: ${p.name}
  annotations:
    policies.kyverno.io/title: "${p.title}"
    policies.kyverno.io/category: "CodeGate"
    policies.kyverno.io/severity: ${p.severity}
    policies.kyverno.io/subject: Pod
    policies.kyverno.io/description: "${p.description.replace(/"/g, '\\"')}"
    codegate.io/rule: ${p.rule}
spec:
  validationFailureAction: ${mode}
  background: true
  rules:
${p.rules}
`,
    ).join("")
  );
}
