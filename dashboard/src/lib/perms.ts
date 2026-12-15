// UI gating only: the API enforces every permission server-side. Hiding a control the user may
// not use keeps the console honest about what will work, nothing more.
export function can(permissions: readonly string[] | undefined, permission: string): boolean {
  if (!permissions) return false;
  return permissions.includes("*") || permissions.includes(permission);
}
