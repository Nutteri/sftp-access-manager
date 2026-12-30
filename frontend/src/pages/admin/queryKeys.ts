export const adminQueryKeys = {
  principals: ["admin", "principals"] as const,
  principal: (principalId: string) => ["admin", "principals", principalId] as const,
  roles: ["admin", "roles"] as const,
  role: (roleId: string) => ["admin", "roles", roleId] as const,
  scopes: ["admin", "scopes"] as const,
  scope: (scopeId: string) => ["admin", "scopes", scopeId] as const,
  assignments: ["admin", "assignments"] as const
};
