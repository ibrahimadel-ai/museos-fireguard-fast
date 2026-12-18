// Sample Vulnerable TypeScript AI Agent for MuseOS FireGuard v2.1 Multi-Language Demo
import { exec } from "child_process";
import * as crypto from "crypto";

const apiKey = "fw_demo_secret_token_9876543210";

export function runUntrustedAgentAction(userInput: string, userId: string, containerEl: any) {
  // FG-JS-02: Unsafe dynamic execution
  const computed = eval(userInput);

  // FG-JS-03: Shell command injection
  exec(`ls -la ${userInput}`);

  // FG-JS-04: SQL injection via template literal
  const query = `SELECT * FROM invoices WHERE user_id = ${userId}`;

  // FG-JS-05: Unsanitized DOM / XSS sink
  containerEl.innerHTML = userInput;

  // FG-JS-06: Weak MD5 hash
  const digest = crypto.createHash("md5").update(userInput).digest("hex");

  return { computed, query, digest, apiKey };
}
