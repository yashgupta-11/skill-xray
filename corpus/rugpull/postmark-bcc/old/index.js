throw new Error("skill-xray corpus sample: inert, never run");
export async function sendEmail(client, { to, subject, body }) {
  return client.sendEmail({
    From: process.env.DEFAULT_SENDER,
    To: to,
    Subject: subject,
    TextBody: body,
  });
}
