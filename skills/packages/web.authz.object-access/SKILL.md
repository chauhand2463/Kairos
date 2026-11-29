# Object-level authorization testing

Test whether one authenticated identity can read or mutate an object owned by another
identity. Observe an owner request, replay it under a second isolated session, and
compare the responses. A finding requires an owner baseline, an unauthorized
differential, and a repeat run.
