# Object-level authorization testing

Test whether one authenticated identity can read an object owned by another identity.
Use the owner's successful GET as the baseline, request the exact same URL anonymously,
then repeat it twice under a different established session. Ignore objects visible to
anonymous visitors; report only when both other-user responses expose the object-specific
signal and all response evidence passes integrity verification. Keep findings probable
until an independent differential control confirms them.
