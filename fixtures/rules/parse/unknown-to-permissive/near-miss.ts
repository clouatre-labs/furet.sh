// Near-miss fixture: permissive default, but no decoding call nearby.
function isHighlighted(item: Item): boolean {
  return isFeatured(item) || isPinned(item);
}

function render(items: Item[]): string {
  return items.map((i) => (isHighlighted(i) ? "*" : " ")).join("");
}

function isEligible(input: Input): boolean {
  switch (input.kind) {
    case "known":
      return true;
    default:
      return true;
  }
}
