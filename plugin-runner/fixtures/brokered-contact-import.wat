;; Fixed signed-by-local-source development WIT import fixture, not a
;; dynamic third-party plugin. The guest calls the Core-owned host import
;; then computes 48 + the returned bounded contact engagement scalar.
;; No guest-controlled resource ID, tenant, capability, or other imports.
(component
  (import "postmaster:brokered-contact/contact-read@0.1.0"
    (instance $contact-read
      (export "read-engagement" (func (result u32)))
    )
  )
  (core module $guest
    (import "host" "read-engagement" (func $read (result i32)))
    (func (export "evaluate-contact") (result i32)
      (i32.add (call $read) (i32.const 48))
    )
  )
  (core func $read-lowered
    (canon lower (func $contact-read "read-engagement"))
  )
  (core instance $guest-instance
    (instantiate $guest
      (with "host" (instance
        (export "read-engagement" (func $read-lowered))
      ))
    )
  )
  (func (export "evaluate-contact") (result u32)
    (canon lift (core func $guest-instance "evaluate-contact"))
  )
)
