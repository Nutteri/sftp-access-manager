export const desiredState="Desired State";
export const observedState="Observed State";

const checks:Record<string,string>={
  Group:"Role availability","Group ID":"Role identity",Directory:"Folder availability","Directory identity":"Folder identity",
  "Access ACL":"Folder permissions","Default ACL":"Inherited permissions",
  "Jail metadata":"Folder protection","SELinux context":"Security label",
  Account:"Account availability","Authorized keys":"Sign-in keys",
};
export const checkName=(property:string)=>checks[property]??property;
export const resourcePath=(kind:string,id:string)=>{
  const area:Record<string,string>={account:"users",role:"roles",folder:"folders","end user":"people"};
  return area[kind]?"/"+area[kind]+"/"+encodeURIComponent(id):null;
};

export function impact(property:string,rule:string):string {
  if(rule==="coverage")return "Access cannot be confirmed until this check succeeds.";
  if(property==="Directory identity")return "Permission changes are blocked. Confirm the folder and its contents before accepting a new identity.";
  if(property==="Default ACL")return "New files and folders may inherit different permissions. Existing files are outside this check.";
  if(property==="Authorized keys"||property.startsWith("Keys for "))return "Expected sign-ins may fail or an unapproved key may still allow access.";
  if(property==="Account"||property==="Directory")return "Users may be unable to connect or reach the assigned folder.";
  if(property==="Group"||property==="Roles"||property==="Assigned accounts")return "Role members may lose access or retain access to folders outside their assignment.";
  return "Folder access may be blocked or extend beyond the approved scope.";
}

export const supportsPlan=(property:string)=>["Account","Directory","Directory identity","Group","Roles","Assigned accounts","Authorized keys","Access ACL","Default ACL"].includes(property);

export function procedure(property:string,coverage:string):string {
  if(coverage==="unsupported")return "Ask the platform administrator to verify this control independently. The current collector cannot verify it.";
  if(coverage!=="fresh")return "Check the collection source and restore monitoring before planning a repair. Select Refresh in Resource health.";
  if(property==="Directory identity")return "Restore folder protection or repair the missing folder first. Refresh health before reviewing its identity.";
  if(property==="Group ID")return "Ask the platform administrator to check the reserved role identity and folder ownership before changing assignments.";
  if(property.startsWith("Keys for "))return "Review the end user's assignment and target sign-in keys. Verify again after provisioning or revocation finishes.";
  if(property==="SELinux context")return "Ask the platform administrator to verify the folder security label against host policy, then repeat collection.";
  return "Ask the platform administrator to investigate this control and correct it through an approved procedure, then repeat collection.";
}
