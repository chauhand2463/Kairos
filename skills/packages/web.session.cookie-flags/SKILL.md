# Session cookie flag review

Inspect `Set-Cookie` headers from a real login exchange and check `Secure`,
`HttpOnly`, and `SameSite` attributes. This is an observation skill: it does not
modify state and must not infer flags that were not observed.
