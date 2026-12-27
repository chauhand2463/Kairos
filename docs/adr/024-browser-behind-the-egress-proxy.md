# ADR 024: The Browser Has No Network; the Worker Fetches Every Page for It

- Status: Accepted
- Date: 2026-12-27
- Deciders: Architecture owner

## Context

Many sites are built by scripts: the HTML is empty and the addresses only appear when a
browser runs the page. Kairos had code for two browsers, but both opened connections
themselves, past the egress proxy, so they were switched off. Every scan of such a site
missed its addresses.

A browser cannot simply be told to use our proxy. The proxy takes one planned action at a
time, not a stream of browser traffic, and a page can send data around a proxy setting
(WebRTC uses UDP).

## Decision

1. **The browser runs alone.** Its container shares one internal network with the worker and
   reaches nothing else. It holds no password, session, evidence or database address.
2. **The worker answers every request of the page.** It fetches the address through the
   egress proxy as a normal planned action, so scope, budget, rate, redaction and the traffic
   log apply unchanged, and hands the answer to the page.
3. **Only `GET` requests to the page's own site are sent.** Other methods, other sites and
   logout addresses are written down (method, address, field names, never values) and refused.
4. **Two walls stay behind this one.** The browser is given a proxy that does not exist, and
   the functions that send UDP are removed from every page. A test opens a page that tries
   each way out and fails if one works.
5. **The browser never sees the session.** The worker adds it to the request, and cookies set
   by the site are not passed on.
6. **What a page asked for is evidence** of type `browser_trace`. Its addresses become the next
   targets of the same user, and its `POST`s become forms. The changed page is not checked for
   findings, because the answer of the target already was.
7. **A page that could not be opened is a named gap.** Without a browser, or when it fails, the
   assessment ends as `COMPLETED_WITH_LIMITATIONS` and says how many pages are missing.
8. **An object belongs to the user whose own pages pointed to it.** Kairos opens every address
   as every user, so an answer alone does not show whose object it is.
9. **The proxy waits up to five seconds for the allowed rate** instead of refusing at once. A
   page asks for several things together, and each refusal would leave a hole in it.

## Limits

- 40 requests, 15 clicks and 45 seconds per page. If a page reaches one of these,
  or a part of it could not be fetched, the result says so.
- 6 pages per assessment, counted per user. Further pages are only fetched, and the result
  does not say so yet.
- Scripts from other sites, such as a CDN, are not loaded. A page that needs them stays empty.
- A site that keeps its login in the browser's storage, not in a cookie or header, looks
  logged out.
- Chromium's own sandbox is off, because it needs rights the container does not have. The
  container is the boundary: no network, no rights, read-only files, one browser per visit.
- The production compose file wires a separate `browser` service and
  `browser-net` (`KAIROS_BROWSER_IMAGE`), built from the `Dockerfile` `browser`
  target. It has not been deployed or verified on a real host; a deployment of
  the earlier platform-only stack still names the gap from point 7.

## Alternatives considered

- **Let the browser use the egress proxy as an ordinary proxy.** Rejected: the proxy would have
  to accept traffic that no task planned and open TLS connections to read it.
- **Keep the Obscura backend.** Rejected: it is a service of another party that opens targets
  itself.
