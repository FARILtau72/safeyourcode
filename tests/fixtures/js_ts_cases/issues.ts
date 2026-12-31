// JavaScript & TypeScript fixture containing known security and logic issues.

export function badEval(code: string): unknown {
  return eval(code);
}

export function badHtml(el: HTMLElement, raw: string): void {
  el.innerHTML = raw;
}

export function badSql(db: { query: (sql: string) => void }, id: string): void {
  db.query(`SELECT * FROM users WHERE id = ${id}`);
}

export function badAssign(role: string): boolean {
  if (role = "admin") {
    return true;
  }
  return false;
}

export function badSelfCompare(x: number): boolean {
  return x === x;
}

export function badCatch(): void {
  try {
    throw new Error("boom");
  } catch (e) {}
}

export async function badForEach(items: string[], fn: (s: string) => Promise<void>): Promise<void> {
  items.forEach(async (item) => {
    await fn(item);
  });
}

// @ts-ignore
export function unsafeCast(val: unknown): string {
  return val as unknown as string;
}
