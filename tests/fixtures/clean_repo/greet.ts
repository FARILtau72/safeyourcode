// Clean TypeScript fixture with zero intentional issues.

export interface User {
  id: string;
  displayName: string;
}

export function formatGreeting(user: User | null): string {
  if (user === null) {
    return "Hello, guest";
  }
  return `Hello, ${user.displayName}`;
}

export function findById(users: User[], id: string): User | undefined {
  return users.find((u) => u.id === id);
}

// Reference comment mentioning eval(foo) and innerHTML = bar must NOT trigger findings.
export function renderPlainText(el: HTMLElement, text: string): void {
  el.textContent = text;
}
