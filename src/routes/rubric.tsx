import { createFileRoute } from "@tanstack/react-router";
import { CHECK_DOCS, GRADE_BANDS } from "@/lib/rubric";

export const Route = createFileRoute("/rubric")({
  head: () => ({
    links: [{ rel: "canonical", href: "https://headlatch.zighresume.com/rubric" }],
  }),
  component: RubricPage,
});

function RubricPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold">Scoring rubric</h1>
        <p className="mt-2 text-sm text-muted">
          Headlatch uses its own rubric, inspired by Mozilla Observatory, SecurityHeaders.com, and
          OWASP guidance. Your mileage may vary by site type. A marketing site and a bank should not
          be graded as if they were the same application.
        </p>
      </div>
      <section>
        <h2 className="font-semibold">Grade table</h2>
        <table className="mt-2 w-full text-left text-sm">
          <thead>
            <tr className="border-b border-border">
              <th className="py-2">Grade</th>
              <th className="py-2">Score</th>
            </tr>
          </thead>
          <tbody>
            {GRADE_BANDS.map((band) => (
              <tr key={band.grade} className="border-b border-border">
                <td className="py-2 font-medium">{band.grade}</td>
                <td className="py-2">{band.range}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="space-y-3">
        {CHECK_DOCS.map((doc) => (
          <article key={doc.title}>
            <h2 className="font-semibold">{doc.title}</h2>
            <p className="text-sm">{doc.body}</p>
          </article>
        ))}
      </section>
      <section id="safety" className="space-y-2">
        <h2 className="font-semibold">How Headlatch stays safe</h2>
        <ul className="list-disc space-y-1 pl-5 text-sm">
          <li>
            The live scanner resolves DNS and refuses any private, loopback, link-local, or metadata
            address before it connects.
          </li>
          <li>
            It connects to the checked address and sends the original host name, so a DNS change
            mid-scan cannot slip through.
          </li>
          <li>
            Every redirect is checked again. Only http and https, and only ports 80, 443, 8080, and
            8443.
          </li>
          <li>
            The server does not forward your cookies or custom headers, and it does not keep the
            response body.
          </li>
          <li>There is no analytics and no tracking. Scan history stays in your browser.</li>
        </ul>
        <p className="text-sm text-muted">
          A scan shows what our server saw for one URL on one request. CDNs and filters may vary
          headers by user agent, path, or region. This is not a penetration test.
        </p>
      </section>
      <section className="space-y-2">
        <h2 className="font-semibold">About this portfolio project</h2>
        <p className="text-sm">
          Headlatch is a portfolio project by Zigh Ghaykub. It inspects HTTP security headers,
          explains the grade in the open, and drafts configuration you can paste into common web
          servers. It is an educational tool for developers and reviewers, not a commercial product
          and not a full security assessment.
        </p>
      </section>
    </div>
  );
}
