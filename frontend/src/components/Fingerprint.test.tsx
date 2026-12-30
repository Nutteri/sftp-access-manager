import {render, screen, fireEvent} from "@testing-library/react";
import {KeyFingerprints} from "./Fingerprint";

it("shortens nested key fingerprints visually and copies the full original", async () => {
  const value = "SHA256:0123456789abcdefghijklmno12345678";
  const writeText = vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal("navigator",{...navigator,clipboard:{writeText}});
  try {
    render(<KeyFingerprints parameters={{desired_keys:[{fingerprint:value,public_key:"raw key"}]}}/>);
    expect(screen.getByText("SHA256:0123456789…12345678")).toBeVisible();
    expect(screen.queryByText("raw key")).toBeNull();
    fireEvent.click(screen.getByLabelText("Copy full fingerprint"));
    await screen.findByText("Copied");
    expect(writeText).toHaveBeenCalledWith(value);
    fireEvent.click(screen.getByText("Show full fingerprint"));
    expect(screen.getByText(value)).toBeVisible();
  } finally { vi.unstubAllGlobals(); }
});
