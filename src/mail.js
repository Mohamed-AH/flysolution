/* Email through Cloudflare Email Routing (send_email binding MAIL). The destination must be a verified address in Email Routing,
   and MAIL_FROM must be an address on a zone that has Email Routing turned on. */
const b64 = s => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const word = s => `=?UTF-8?B?${b64(s)}?=`;

export function mime({ from, to, subject, text, date = new Date() }) {
  const id = `<${crypto.randomUUID()}@${from.split("@")[1]}>`;
  const body = b64(text).replace(/.{76}/g, "$&\r\n");
  return [`From: ${word("Sites dashboard")} <${from}>`, `To: <${to}>`, `Subject: ${word(subject)}`, `Date: ${date.toUTCString()}`,
    `Message-ID: ${id}`, "MIME-Version: 1.0", "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: base64", "", body].join("\r\n");
}

export async function sendMail(env, subject, text) {
  if (!env.MAIL || !env.MAIL_FROM || !env.MAIL_TO) { console.log("mail not configured:", subject); return false; }
  const EmailMessage = globalThis.__TestEmailMessage || (await import("cloudflare:email")).EmailMessage;   // tests run in Node, which has no cloudflare:email
  const link = env.DASHBOARD_URL ? `\n\nDashboard: ${env.DASHBOARD_URL}` : "";
  await env.MAIL.send(new EmailMessage(env.MAIL_FROM, env.MAIL_TO, mime({ from: env.MAIL_FROM, to: env.MAIL_TO, subject, text: text + link })));
  return true;
}
