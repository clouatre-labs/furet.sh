// Positive fixture: unknown arm maps to true near a decode call.
function isEnabled(raw: string): boolean {
  const mode = JSON.parse(raw);
  switch (mode) {
    case "strict":
      return true;
    default:
      return true;
  }
}
