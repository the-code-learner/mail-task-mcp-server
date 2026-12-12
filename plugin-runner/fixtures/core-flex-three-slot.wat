;; Reviewed v10 development Component Model with 3 host-owned scalar imports.
;; Actual service names, resources and permissions NEVER appear in guest ABI.
;; Host-only pinned signed manifest maps slots 0/1/2 to independent grants.
;; result = 1000 + engagement(0..5)*64 + priority(0..3)*8 + provider(0..1).
(component
  (import "postmaster:core-services/scalar-services@0.1.0"
    (instance $services
      (export "read-scalar" (func (param "slot" u32) (result u32)))
    )
  )
  (core module $guest
    (import "host" "read-scalar" (func $read (param i32) (result i32)))
    (func (export "evaluate-bounded") (result i32)
      (i32.add
        (i32.const 1000)
        (i32.add
          (i32.mul (call $read (i32.const 0)) (i32.const 64))
          (i32.add
            (i32.mul (call $read (i32.const 1)) (i32.const 8))
            (call $read (i32.const 2))
          )
        )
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
  (func (export "evaluate-bounded") (result u32)
    (canon lift (core func $guest-instance "evaluate-bounded"))
  )
)
