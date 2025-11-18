;; unmodifiable-scroll-protocol
;; ========================================
;; CONSTANTS AND ADMINISTRATIVE DEFINITIONS
;; ========================================

(define-constant PROTOCOL_OWNER tx-sender)

;; ========================================
;; ERROR CODES
;; ========================================

(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_ENTRY_EXISTS (err u402))
(define-constant ERR_NAME_INVALID (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_CATEGORY_INVALID (err u406))
(define-constant ERR_OPERATION_FORBIDDEN (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_VALIDATION_ERROR (err u409))
(define-constant ERR_PRINCIPAL_ERROR (err u410))
(define-constant ERR_WATCHER_EXISTS (err u411))
(define-constant ERR_WATCHER_NOT_FOUND (err u412))

;; ========================================
;; STATE VARIABLES
;; ========================================

(define-data-var entry-id-counter uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

(define-map access-control-table
  { entry-identifier: uint, accessor: principal }
  { 
    access-granted: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

(define-map watcher-tracking-map
  { watcher-principal: principal, entry-identifier: uint }
  {
    tracking-started: uint,
    last-tracked: uint
  }
)

(define-map primary-data-vault
  { entry-identifier: uint }
  {
    entry-name: (string-ascii 64),
    owner-principal: principal,
    value-amount: uint,
    created-at-block: uint,
    category-tag: (string-ascii 32),
    description-text: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)


;; ========================================
;; ENTRY MODIFICATION
;; ========================================

(define-public (update-entry-data (entry-identifier uint) (new-name (string-ascii 64)) (new-value uint) 
                                  (new-category (string-ascii 32)) (new-description (string-ascii 128)) 
                                  (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-principal entry-info) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-name) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-name) u65) ERR_NAME_INVALID)
    (asserts! (> new-value u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-value u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-category) u0) ERR_CATEGORY_INVALID)
    (asserts! (< (len new-category) u33) ERR_CATEGORY_INVALID)
    (asserts! (> (len new-description) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-description) u129) ERR_NAME_INVALID)
    (asserts! (validate-tag-list new-tags) ERR_NAME_INVALID)

    (map-set primary-data-vault
      { entry-identifier: entry-identifier }
      (merge entry-info { 
        entry-name: new-name, 
        value-amount: new-value, 
        category-tag: new-category, 
        description-text: new-description, 
        metadata-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ENTRY DELETION
;; ========================================

(define-public (remove-entry (entry-identifier uint))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-principal entry-info) tx-sender) ERR_NOT_AUTHORIZED)

    (map-delete primary-data-vault { entry-identifier: entry-identifier })
    (ok true)
  )
)

;; ========================================
;; WATCHER FUNCTIONALITY
;; ========================================

(define-public (enable-entry-watcher (entry-identifier uint))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-identifier tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-being-watched entry-identifier tx-sender)) ERR_WATCHER_EXISTS)

    (map-insert watcher-tracking-map
      { watcher-principal: tx-sender, entry-identifier: entry-identifier }
      {
        tracking-started: block-height,
        last-tracked: block-height
      }
    )
    (ok true)
  )
)

(define-public (disable-entry-watcher (entry-identifier uint))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-being-watched entry-identifier tx-sender) ERR_WATCHER_NOT_FOUND)

    (map-delete watcher-tracking-map { watcher-principal: tx-sender, entry-identifier: entry-identifier })
    (ok true)
  )
)

;; ========================================
;; ADVANCED VERIFICATION OPERATIONS
;; ========================================

(define-public (execute-verification-protocol (entry-identifier uint) (verification-value uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
      (access-info (unwrap! (map-get? access-control-table { entry-identifier: entry-identifier, accessor: tx-sender }) ERR_ACCESS_DENIED))
      (computed-hash (+ entry-identifier block-height (get value-amount entry-info)))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-identifier tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation-label) u0) ERR_NAME_INVALID)
    (asserts! (< (len operation-label) u33) ERR_NAME_INVALID)
    (asserts! (> verification-value u0) ERR_VALIDATION_ERROR)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-value u1000)) ERR_VALIDATION_ERROR)

    (map-set access-control-table
      { entry-identifier: entry-identifier, accessor: tx-sender }
      (merge access-info { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (create-audit-log (entry-identifier uint) (access-mode (string-ascii 32)) (log-message (string-ascii 96)))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-identifier tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len access-mode) u0) ERR_NAME_INVALID)
    (asserts! (< (len access-mode) u33) ERR_NAME_INVALID)
    (asserts! (> (len log-message) u0) ERR_NAME_INVALID)
    (asserts! (< (len log-message) u97) ERR_NAME_INVALID)

    (map-set access-control-table
      { entry-identifier: entry-identifier, accessor: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VALIDATION
;; ========================================

(define-public (validate-entry-integrity (entry-identifier uint))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
      (owner-access (map-get? access-control-table { entry-identifier: entry-identifier, accessor: (get owner-principal entry-info) }))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-identifier tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some owner-access) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get entry-name entry-info)) u0) (< (len (get entry-name entry-info)) u65)) ERR_NAME_INVALID)
    (asserts! (and (> (get value-amount entry-info) u0) (< (get value-amount entry-info) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get category-tag entry-info)) u0) (< (len (get category-tag entry-info)) u33)) ERR_CATEGORY_INVALID)
    (asserts! (and (> (len (get description-text entry-info)) u0) (< (len (get description-text entry-info)) u129)) ERR_NAME_INVALID)
    (asserts! (validate-tag-list (get metadata-tags entry-info)) ERR_NAME_INVALID)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE
;; ========================================

(define-public (admin-force-transfer (entry-identifier uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OWNER) ERR_NOT_AUTHORIZED)
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-valid-principal new-owner) ERR_PRINCIPAL_ERROR)
    (asserts! (> (len justification) u0) ERR_NAME_INVALID)
    (asserts! (< (len justification) u65) ERR_NAME_INVALID)
    (asserts! (not (is-eq new-owner (get owner-principal entry-info))) ERR_VALIDATION_ERROR)

    (map-set primary-data-vault
      { entry-identifier: entry-identifier }
      (merge entry-info { owner-principal: new-owner })
    )

    (map-set access-control-table
      { entry-identifier: entry-identifier, accessor: new-owner }
      {
        access-granted: true,
        authorized-by: PROTOCOL_OWNER,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; INTERNAL VALIDATION HELPERS
;; ========================================

(define-private (does-entry-exist (entry-identifier uint))
  (is-some (map-get? primary-data-vault { entry-identifier: entry-identifier }))
)

(define-private (is-owner-of-entry (entry-identifier uint) (caller principal))
  (match (map-get? primary-data-vault { entry-identifier: entry-identifier })
    entry-info (is-eq (get owner-principal entry-info) caller)
    false
  )
)

(define-private (is-valid-principal (principal-to-check principal))
  (not (is-eq principal-to-check 'ST000000000000000000002AMW42H))
)

(define-private (has-access-rights (entry-identifier uint) (accessor principal))
  (match (map-get? access-control-table { entry-identifier: entry-identifier, accessor: accessor })
    access-info (get access-granted access-info)
    false
  )
)

(define-private (is-being-watched (entry-identifier uint) (watcher principal))
  (is-some (map-get? watcher-tracking-map { watcher-principal: watcher, entry-identifier: entry-identifier }))
)

;; ========================================
;; METADATA TAG VALIDATION
;; ========================================

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; ========================================
;; READ-ONLY FUNCTIONS
;; ========================================

(define-read-only (query-watcher-status (entry-identifier uint))
  (ok (is-being-watched entry-identifier tx-sender))
)

(define-read-only (query-access-status (entry-identifier uint) (accessor principal))
  (ok (has-access-rights entry-identifier accessor))
)

;; ========================================
;; PUBLIC ENTRY CREATION
;; ========================================

(define-public (register-new-entry (entry-name (string-ascii 64)) (value-amount uint) (category-tag (string-ascii 32)) 
                                   (description-text (string-ascii 128)) (metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get entry-id-counter) u1))
    )
    (asserts! (> (len entry-name) u0) ERR_NAME_INVALID)
    (asserts! (< (len entry-name) u65) ERR_NAME_INVALID)
    (asserts! (> value-amount u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< value-amount u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len category-tag) u0) ERR_CATEGORY_INVALID)
    (asserts! (< (len category-tag) u33) ERR_CATEGORY_INVALID)
    (asserts! (> (len description-text) u0) ERR_NAME_INVALID)
    (asserts! (< (len description-text) u129) ERR_NAME_INVALID)
    (asserts! (validate-tag-list metadata-tags) ERR_NAME_INVALID)

    (map-insert primary-data-vault
      { entry-identifier: new-entry-id }
      {
        entry-name: entry-name,
        owner-principal: tx-sender,
        value-amount: value-amount,
        created-at-block: block-height,
        category-tag: category-tag,
        description-text: description-text,
        metadata-tags: metadata-tags
      }
    )

    (map-insert access-control-table
      { entry-identifier: new-entry-id, accessor: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set entry-id-counter new-entry-id)
    (ok new-entry-id)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER
;; ========================================

(define-public (transfer-entry-ownership (entry-identifier uint) (new-owner principal))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-identifier tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_VALIDATION_ERROR)
    (asserts! (is-valid-principal new-owner) ERR_PRINCIPAL_ERROR)

    (map-set primary-data-vault
      { entry-identifier: entry-identifier }
      (merge entry-info { owner-principal: new-owner })
    )

    (map-set access-control-table
      { entry-identifier: entry-identifier, accessor: new-owner }
      {
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS CONTROL MANAGEMENT
;; ========================================

(define-public (authorize-accessor (entry-identifier uint) (accessor principal))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-identifier tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-set access-control-table
      { entry-identifier: entry-identifier, accessor: accessor }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-accessor (entry-identifier uint) (accessor principal))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
      (access-info (unwrap! (map-get? access-control-table { entry-identifier: entry-identifier, accessor: accessor }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-identifier tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-delete access-control-table { entry-identifier: entry-identifier, accessor: accessor })
    (if (is-being-watched entry-identifier accessor)
      (map-delete watcher-tracking-map { watcher-principal: accessor, entry-identifier: entry-identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; BULK PERMISSION RESET
;; ========================================

(define-public (reset-all-access-controls (entry-identifier uint))
  (let
    (
      (entry-info (unwrap! (map-get? primary-data-vault { entry-identifier: entry-identifier }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-owner-of-entry entry-identifier tx-sender) ERR_NOT_AUTHORIZED)

    (map-set access-control-table
      { entry-identifier: entry-identifier, accessor: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

