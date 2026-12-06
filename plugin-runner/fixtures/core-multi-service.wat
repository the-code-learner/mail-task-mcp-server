;; Fixed development Component Model guest. It chooses two distinct
;; host services at run time, but the Core owns the slot->service mapping.
;; No guest network/filesystem/tenant/contact/grant imports.
;; Proposal = 100 + 8 * engagement(0..5) + priority(0..3).
(component
  (import "postmaster:core-services/scalar-services@0.1.0"
    (instance $services
      (export "read-scalar" (func (param "slot" u32) (result u32)))
    )
  )
  (core module $guest
    (import "host" "read-scalar" (func $read (param i32) (result i32)))
    (func (export "evaluate") (result i32)
      (i32.add
        (i32.add
          (i32.const 100)
          (i32.mul (call $read (i32.const 0)) (i32.const 8))
        )
        (call $read (i32.const 1))
      )
    )
  )
  (core func $read-lowered
    (canon lower (func $services "read-scalar"))
  )
  (core instance $guest-instance
    (instantiate $guest
      (with "host" (instance
        (export "read-scalar" (func $read-lowered))
      ))
    )
  )
  (func (export "evaluate") (result u32)
    (canon lift (core func $guest-instance "evaluate"))
  )
)
