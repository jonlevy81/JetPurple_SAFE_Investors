# JetPurple Investor Portal — deploy guide

Same dance you already know:
1. New GitHub repo (e.g. jetpurple-investors) -> upload these 5 files -> Commit.
2. Render -> New -> Blueprint (or Web Service) -> connect the repo.
3. Environment variables:
   - AUTHORIZED_INVESTORS  ->  email:code pairs, comma separated. Example:
       jane@fund.com:ORCHID7, mike@capital.com:TAILWIND9
     (You send each investor their code privately. Email must match exactly.)
   - ADMIN_PASSWORD  ->  strong password for YOUR dashboard at /admin (user: admin)
   - NOTIFY_WEBHOOK  ->  optional Slack/Zapier webhook URL; you get a message
     the moment an investor logs in. Leave blank to skip.
4. Deploy -> Live -> your data room is at the Render URL.

How it works:
- Investor enters authorized email + their code. Their 3-hour window starts
  at FIRST login and cannot be restarted by logging out.
- Every login pings your webhook (if set) and is logged.
- The site records time spent on each section (hero, arms-race, story,
  offering, financials, membership, contact) per investor.
- Your dashboard: https://YOUR-URL/admin  (login: admin / ADMIN_PASSWORD)

Honest limitations (v1):
- Analytics live in a SQLite file on the service; they survive restarts but
  reset on a fresh deploy unless you attach a Render persistent disk.
- Email-link ("magic link") login and email notifications need an email
  provider (e.g. Resend/Postmark) — easy upgrade when you want it.
- HAVE SECURITIES COUNSEL REVIEW ALL COPY BEFORE INVITING INVESTORS.
