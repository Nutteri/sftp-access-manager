export const operatorQueryKeys = {
  users: ["operator", "users"] as const,
  user: (userId: string) => ["operator", "users", userId] as const,
  readiness: ["operator", "readiness"] as const,
  workflows: ["operator", "workflows"] as const,
  userReadiness: (userId: string) => ["operator", "users", userId, "readiness"] as const,
  userNextSteps: (userId: string) => ["operator", "users", userId, "next-steps"] as const,
  userWorkflowEvents: (userId: string, eventType: string) =>
    ["operator", "users", userId, "workflow-events", eventType] as const
};
