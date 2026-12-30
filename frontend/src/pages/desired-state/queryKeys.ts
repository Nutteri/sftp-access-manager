export const desiredStateQueryKeys = {
  users: ["desired-state", "users"] as const,
  user: (userId: string) => ["desired-state", "users", userId] as const,
  roles: ["desired-state", "roles"] as const,
  role: (roleId: string) => ["desired-state", "roles", roleId] as const,
  folders: ["desired-state", "folders"] as const,
  folder: (folderId: string) => ["desired-state", "folders", folderId] as const,
  grants: ["desired-state", "grants"] as const,
  inboundKeys: (userId: string) => ["desired-state", "users", userId, "inbound-keys"] as const,
  inboundKey: (userId: string, keyId: string) =>
    ["desired-state", "users", userId, "inbound-keys", keyId] as const,
  serviceIdentityKeys: (userId: string) =>
    ["desired-state", "users", userId, "service-identity-keys"] as const,
  serviceIdentityKey: (userId: string, keyId: string) =>
    ["desired-state", "users", userId, "service-identity-keys", keyId] as const
};
