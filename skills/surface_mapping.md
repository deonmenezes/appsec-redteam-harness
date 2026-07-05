## Attack Surface Mapping Procedures

### Passive Reconnaissance Checklist
1. Fetch robots.txt, sitemap.xml, /.well-known/security.txt, /crossdomain.xml, /clientaccesspolicy.xml.
2. Check HTTP response headers on the root URL: Server, X-Powered-By, Via, Set-Cookie (note all attributes), Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Access-Control-Allow-Origin.
3. Inspect HTML meta tags, generator tags, JS bundle filenames for framework/version clues.
4. Check /swagger.json, /openapi.json, /api-docs, /graphql (introspection query), /wsdl for API schema exposure.
5. Check error pages: send a 404/500-triggering request and record full error output for stack traces.

### Active Crawling Procedure
1. Start from the root URL. Follow all <a href>, <form action>, JS fetch/XHR patterns visible in page source.
2. For each discovered URL, record: method, full URL with query params, POST body params if form, authentication requirement (200 vs 301/403/401).
3. Enumerate common paths: /admin, /administrator, /dashboard, /api/, /v1/, /v2/, /internal/, /debug, /actuator, /metrics, /health.
4. For each form: record action URL, method, all field names (including hidden fields), presence of CSRF token field.

### Authentication Flow Mapping
1. Map login form: URL, method, credential field names, redirect-on-success URL, error message behavior (enumerate vs. generic).
2. Map password reset: trigger URL, email/token delivery method, token in URL vs. body, expiry.
3. Map session: cookie names, Secure/HttpOnly/SameSite attributes, token format (JWT/opaque), logout endpoint.
4. Note any OAuth/SAML endpoints: authorization_endpoint, token_endpoint, redirect_uri parameter.

### Common Pitfalls
- Missing JS-rendered routes: note if the app is a SPA — flag for manual JS analysis.
- Do not follow off-domain links — log them as out-of-scope observations only.
- Robots.txt Disallow entries are high-value targets — enumerate them but stay in scope.
- Record ALL cookie attributes: missing Secure or HttpOnly is a finding for vuln_hunter.