export function buildGreeting(who: string): string {
  return "<p>Hello " + who + "</p>";
}

export class Greeter {
  prefix: string;

  constructor(prefix: string) {
    this.prefix = prefix;
  }

  greet(who: string): string {
    return this.prefix + buildGreeting(who);
  }
}
