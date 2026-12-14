// Negative fixture: unknown arm fails closed.
function isEnabled(raw: string): boolean {
  const mode = JSON.parse(raw);
  switch (mode) {
    case "strict":
      return true;
    default:
      return false;
  }
}
