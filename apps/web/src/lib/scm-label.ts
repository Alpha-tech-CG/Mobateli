/** Display name of a repository's SCM provider. */
export const SCM_LABELS: Record<string, string> = {
  github: "GitHub",
  gitlab: "GitLab",
  bitbucket: "Bitbucket",
  azure_devops: "Azure DevOps",
};

export const scmLabel = (provider: string): string => SCM_LABELS[provider] ?? provider;
