import type {ReactElement} from "react";

export const methods = {generate:"Generate only", import:"Import only", choice:"User choice"};
export type Method = keyof typeof methods;

export function KeyProvisioning({value = "generate", change}: {
  value?: Method; change?: (value: Method) => void;
}): ReactElement {
  return <label><span>Key provisioning policy</span>
    <select name="provisioning_policy" aria-label="Key provisioning policy" required
      {...(change ? {value, onChange:(e:React.ChangeEvent<HTMLSelectElement>)=>change(e.target.value as Method)}
        : {defaultValue:value})}>
      <option value="generate">Generate only (default)</option>
      <option value="import">Import only</option>
      <option value="choice">User choice</option>
    </select>
  </label>;
}
