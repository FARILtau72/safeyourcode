// Intentionally flawed TypeScript example for demonstrating CodeSentinel findings.
// Do not execute in production.

export function renderComment(target: HTMLElement, userHtml: string): void {
  target.innerHTML = userHtml;
}

export function checkStatus(status: string): boolean {
  if (status = "active") {
    return true;
  }
  return false;
}

export async function processItems(items: string[], work: (s: string) => Promise<void>): Promise<void> {
  items.forEach(async (item) => {
    await work(item);
  });
}

export function safeLookup(value: string): string {
  try {
    return JSON.parse(value) as any;
  } catch (err) {}
  return "";
}
