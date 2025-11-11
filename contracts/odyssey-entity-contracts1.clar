;; odyssey-entity
;; Manages permission structures and lifecycle tracking for registered entities

;; ========================================
;; CONSTANT DEFINITIONS
;; ========================================

(define-constant PROTOCOL_ADMIN tx-sender)

(define-constant ERR_ENTITY_NOT_FOUND (err u401))
(define-constant ERR_ENTITY_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_IDENTIFIER (err u403))
(define-constant ERR_MASS_OUT_OF_BOUNDS (err u404))
(define-constant ERR_INSUFFICIENT_RIGHTS (err u405))
(define-constant ERR_ORIGIN_STRING_INVALID (err u406))
(define-constant ERR_ACCESS_DENIED (err u407))
(define-constant ERR_VIEW_RIGHTS_MISSING (err u408))
(define-constant ERR_VERIFICATION_FAILED (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_BOOKMARK_EXISTS (err u411))
(define-constant ERR_BOOKMARK_NOT_FOUND (err u412))

;; ========================================
;; STATE VARIABLES
;; ========================================

(define-data-var registry-counter uint u0)

;; ========================================
;; DATA MAPS
;; ========================================

(define-map entity-registry
  { entity-identifier: uint }
  {
    designation: (string-ascii 64),
    controller: principal,
    weight-units: uint,
    registration-height: uint,
    origin-coordinates: (string-ascii 32),
    metadata-info: (string-ascii 128),
    taxonomy-tags: (list 10 (string-ascii 32))
  }
)

(define-map controller-bookmarks
  { controller-principal: principal, entity-ref: uint }
  {
    bookmark-height: uint,
    modification-height: uint
  }
)

(define-map permission-registry
  { entity-ref: uint, accessor: principal }
  {
    read-allowed: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)


;; ========================================
;; PERMISSION MANAGEMENT
;; ========================================

(define-public (authorize-read-access (entity-identifier uint) (target-accessor principal))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (verify-controller-rights entity-identifier tx-sender) ERR_INSUFFICIENT_RIGHTS)
    (asserts! (not (is-eq target-accessor tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set permission-registry
      { entity-ref: entity-identifier, accessor: target-accessor }
      { 
        read-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-read-access (entity-identifier uint) (target-accessor principal))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
      (access-record (unwrap! (map-get? permission-registry { entity-ref: entity-identifier, accessor: target-accessor }) ERR_INSUFFICIENT_RIGHTS))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (verify-controller-rights entity-identifier tx-sender) ERR_INSUFFICIENT_RIGHTS)
    (asserts! (not (is-eq target-accessor tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete permission-registry { entity-ref: entity-identifier, accessor: target-accessor })

    (if (bookmark-exists-check entity-identifier target-accessor)
      (map-delete controller-bookmarks { controller-principal: target-accessor, entity-ref: entity-identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER
;; ========================================

(define-public (reassign-controller (entity-identifier uint) (successor-controller principal))
  (let
    (
      (current-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (verify-controller-rights entity-identifier tx-sender) ERR_INSUFFICIENT_RIGHTS)
    (asserts! (not (is-eq successor-controller tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (validate-principal-address successor-controller) ERR_PRINCIPAL_INVALID)

    (map-set entity-registry
      { entity-identifier: entity-identifier }
      (merge current-entity { controller: successor-controller })
    )

    (map-set permission-registry
      { entity-ref: entity-identifier, accessor: successor-controller }
      {
        read-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; AUDIT OPERATIONS
;; ========================================

(define-public (log-audit-event (entity-identifier uint) (event-category (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (check-read-permission entity-identifier tx-sender) ERR_VIEW_RIGHTS_MISSING)
    (asserts! (> (len event-category) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len event-category) u33) ERR_INVALID_IDENTIFIER)
    (asserts! (> (len event-description) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len event-description) u97) ERR_INVALID_IDENTIFIER)

    (map-set permission-registry
      { entity-ref: entity-identifier, accessor: tx-sender }
      { 
        read-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION
;; ========================================

(define-public (validate-entity-integrity (entity-identifier uint))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
      (controller-access (map-get? permission-registry { entity-ref: entity-identifier, accessor: (get controller referenced-entity) }))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (verify-controller-rights entity-identifier tx-sender) ERR_INSUFFICIENT_RIGHTS)

    (asserts! (is-some controller-access) ERR_VIEW_RIGHTS_MISSING)
    (asserts! (and (> (len (get designation referenced-entity)) u0) (< (len (get designation referenced-entity)) u65)) ERR_INVALID_IDENTIFIER)
    (asserts! (and (> (get weight-units referenced-entity) u0) (< (get weight-units referenced-entity) u1000000000)) ERR_MASS_OUT_OF_BOUNDS)
    (asserts! (and (> (len (get origin-coordinates referenced-entity)) u0) (< (len (get origin-coordinates referenced-entity)) u33)) ERR_ORIGIN_STRING_INVALID)
    (asserts! (and (> (len (get metadata-info referenced-entity)) u0) (< (len (get metadata-info referenced-entity)) u129)) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-all-tags (get taxonomy-tags referenced-entity)) ERR_INVALID_IDENTIFIER)

    (ok true)
  )
)

;; ========================================
;; ADMIN OVERRIDE FUNCTIONS
;; ========================================

(define-public (force-controller-change (entity-identifier uint) (override-controller principal) (justification (string-ascii 64)))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMIN) ERR_INSUFFICIENT_RIGHTS)
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (validate-principal-address override-controller) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len justification) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (not (is-eq override-controller (get controller referenced-entity))) ERR_VERIFICATION_FAILED)

    (map-set entity-registry
      { entity-identifier: entity-identifier }
      (merge referenced-entity { controller: override-controller })
    )

    (map-set permission-registry
      { entity-ref: entity-identifier, accessor: override-controller }
      {
        read-allowed: true,
        authorized-by: PROTOCOL_ADMIN,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (reset-all-permissions (entity-identifier uint))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (verify-controller-rights entity-identifier tx-sender) ERR_INSUFFICIENT_RIGHTS)

    (map-set permission-registry
      { entity-ref: entity-identifier, accessor: tx-sender }
      { 
        read-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION PROTOCOL
;; ========================================

(define-public (execute-security-verification (entity-identifier uint) (challenge-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
      (access-data (unwrap! (map-get? permission-registry { entity-ref: entity-identifier, accessor: tx-sender }) ERR_VIEW_RIGHTS_MISSING))
      (hash-computation (+ entity-identifier block-height (get weight-units referenced-entity)))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (check-read-permission entity-identifier tx-sender) ERR_VIEW_RIGHTS_MISSING)
    (asserts! (> (len operation-label) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-label) u33) ERR_INVALID_IDENTIFIER)
    (asserts! (> challenge-code u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod hash-computation u1000) (mod challenge-code u1000)) ERR_VERIFICATION_FAILED)

    (map-set permission-registry
      { entity-ref: entity-identifier, accessor: tx-sender }
      (merge access-data { authorization-height: block-height })
    )

    (ok hash-computation)
  )
)

;; ========================================
;; READ-ONLY HELPER FUNCTIONS
;; ========================================

(define-private (entity-exists-check (entity-identifier uint))
  (is-some (map-get? entity-registry { entity-identifier: entity-identifier }))
)

(define-private (verify-controller-rights (entity-identifier uint) (caller principal))
  (match (map-get? entity-registry { entity-identifier: entity-identifier })
    entity-data (is-eq (get controller entity-data) caller)
    false
  )
)

(define-private (validate-principal-address (caller principal))
  (not (is-eq caller 'ST000000000000000000002AMW42H))
)

(define-private (check-read-permission (entity-identifier uint) (caller principal))
  (match (map-get? permission-registry { entity-ref: entity-identifier, accessor: caller })
    rights-data (get read-allowed rights-data)
    false
  )
)

(define-private (bookmark-exists-check (entity-identifier uint) (caller principal))
  (is-some (map-get? controller-bookmarks { controller-principal: caller, entity-ref: entity-identifier }))
)

(define-private (retrieve-entity-weight (entity-identifier uint))
  (default-to u0 
    (get weight-units 
      (map-get? entity-registry { entity-identifier: entity-identifier })
    )
  )
)

;; ========================================
;; TAG VALIDATION LOGIC
;; ========================================

(define-private (validate-single-tag (taxonomy-tag (string-ascii 32)))
  (and 
    (> (len taxonomy-tag) u0)
    (< (len taxonomy-tag) u33)
  )
)

(define-private (validate-all-tags (taxonomy-tags (list 10 (string-ascii 32))))
  (and
    (> (len taxonomy-tags) u0)
    (<= (len taxonomy-tags) u10)
    (is-eq (len (filter validate-single-tag taxonomy-tags)) (len taxonomy-tags))
  )
)

;; ========================================
;; ENTITY REGISTRATION
;; ========================================

(define-public (register-entity (designation (string-ascii 64)) (weight uint) (origin (string-ascii 32)) 
                                (metadata (string-ascii 128)) (taxonomy (list 10 (string-ascii 32))))
  (let
    (
      (next-identifier (+ (var-get registry-counter) u1))
    )
    (asserts! (> (len designation) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len designation) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> weight u0) ERR_MASS_OUT_OF_BOUNDS)
    (asserts! (< weight u1000000000) ERR_MASS_OUT_OF_BOUNDS)
    (asserts! (> (len origin) u0) ERR_ORIGIN_STRING_INVALID)
    (asserts! (< (len origin) u33) ERR_ORIGIN_STRING_INVALID)
    (asserts! (> (len metadata) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len metadata) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-all-tags taxonomy) ERR_INVALID_IDENTIFIER)

    (map-insert entity-registry
      { entity-identifier: next-identifier }
      {
        designation: designation,
        controller: tx-sender,
        weight-units: weight,
        registration-height: block-height,
        origin-coordinates: origin,
        metadata-info: metadata,
        taxonomy-tags: taxonomy
      }
    )

    (map-insert permission-registry
      { entity-ref: next-identifier, accessor: tx-sender }
      { 
        read-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set registry-counter next-identifier)
    (ok next-identifier)
  )
)

;; ========================================
;; ENTITY MODIFICATION
;; ========================================

(define-public (modify-entity-data (entity-identifier uint) (updated-designation (string-ascii 64)) (updated-weight uint) 
                                   (updated-origin (string-ascii 32)) (updated-metadata (string-ascii 128)) 
                                   (updated-taxonomy (list 10 (string-ascii 32))))
  (let
    (
      (current-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller current-entity) tx-sender) ERR_INSUFFICIENT_RIGHTS)
    (asserts! (> (len updated-designation) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-designation) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> updated-weight u0) ERR_MASS_OUT_OF_BOUNDS)
    (asserts! (< updated-weight u1000000000) ERR_MASS_OUT_OF_BOUNDS)
    (asserts! (> (len updated-origin) u0) ERR_ORIGIN_STRING_INVALID)
    (asserts! (< (len updated-origin) u33) ERR_ORIGIN_STRING_INVALID)
    (asserts! (> (len updated-metadata) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-metadata) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-all-tags updated-taxonomy) ERR_INVALID_IDENTIFIER)

    (map-set entity-registry
      { entity-identifier: entity-identifier }
      (merge current-entity { 
        designation: updated-designation, 
        weight-units: updated-weight, 
        origin-coordinates: updated-origin, 
        metadata-info: updated-metadata, 
        taxonomy-tags: updated-taxonomy 
      })
    )
    (ok true)
  )
)

(define-public (remove-entity (entity-identifier uint))
  (let
    (
      (entity-to-remove (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller entity-to-remove) tx-sender) ERR_INSUFFICIENT_RIGHTS)

    (map-delete entity-registry { entity-identifier: entity-identifier })
    (ok true)
  )
)

;; ========================================
;; BOOKMARK OPERATIONS
;; ========================================

(define-public (create-bookmark (entity-identifier uint))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (check-read-permission entity-identifier tx-sender) ERR_VIEW_RIGHTS_MISSING)
    (asserts! (not (bookmark-exists-check entity-identifier tx-sender)) ERR_BOOKMARK_EXISTS)

    (map-insert controller-bookmarks
      { controller-principal: tx-sender, entity-ref: entity-identifier }
      {
        bookmark-height: block-height,
        modification-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (delete-bookmark (entity-identifier uint))
  (let
    (
      (referenced-entity (unwrap! (map-get? entity-registry { entity-identifier: entity-identifier }) ERR_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-exists-check entity-identifier) ERR_ENTITY_NOT_FOUND)
    (asserts! (bookmark-exists-check entity-identifier tx-sender) ERR_BOOKMARK_NOT_FOUND)

    (map-delete controller-bookmarks { controller-principal: tx-sender, entity-ref: entity-identifier })
    (ok true)
  )
)


