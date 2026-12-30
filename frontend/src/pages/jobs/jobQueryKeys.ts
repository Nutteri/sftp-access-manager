export const jobQueryKeys = {
  jobs: ["jobs"] as const,
  job: (jobId: string) => ["jobs", jobId] as const,
  jobActions: (jobId: string) => ["jobs", jobId, "actions"] as const
};
