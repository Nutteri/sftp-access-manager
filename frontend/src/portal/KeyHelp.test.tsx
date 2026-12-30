import { render, screen, fireEvent } from "@testing-library/react";
import { permissionCommands, KeyHelp } from "./KeyHelp";

it("scopes permission commands to a single safe download", () => {
  expect(permissionCommands("../bad")).toBeNull();
  expect(permissionCommands("a';id")).toBeNull();
  const commands = permissionCommands("alice_sftp")!;
  expect(commands[0]).toContain("sftp-alice_sftp.key");
  expect(commands[0]).toContain("GetOwner");
  expect(commands[0]).toContain("AreAccessRulesProtected");
  expect(commands[1]).toBe("chmod 600 './sftp-alice_sftp.key'");
});
it("keeps instructions behind one dialog and switches filenames", () => {
  render(<KeyHelp accounts={["alice","bob"]}/>);
  const dialog = document.querySelector("dialog")!;
  expect(dialog.open).toBe(false);
  dialog.showModal = () => {dialog.open=true;};
  fireEvent.click(screen.getByText("Key permission help",{selector:"button"}));
  expect(dialog.open).toBe(true);
  expect([...dialog.querySelectorAll("summary")].map(s=>s.textContent)).toEqual(["Windows","Linux","macOS"]);
  fireEvent.change(screen.getByRole("combobox"),{target:{value:"bob"}});
  expect(dialog.textContent).toContain("sftp-bob.key");
  expect(dialog.textContent).not.toContain("sftp-alice.key");
});
