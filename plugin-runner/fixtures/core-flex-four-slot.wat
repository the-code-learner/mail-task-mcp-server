;; Development-only 4-slot Component Model, signed by publisher/approved
;; independently by Core per tenant. The guest sees only numeric read-scalar;
;; exact resource IDs, Core grants, API URLs and values stay in host policy.
;; Proposal: 1000 + engagement*64 + priority*8 + provider + masked*512.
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
            (i32.add
              (call $read (i32.const 2))
              (i32.mul (call $read (i32.const 3)) (i32.const 512))
            )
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
