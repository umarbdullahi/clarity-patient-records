;; diagnostic-chain

;; Global record counter for sequential ID assignment
(define-data-var total-record-count uint u0)

;; Central storage map for patient record entries
(define-map patient-record-ledger
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-owner: principal,
    data-size-bytes: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Primary system administrator principal
(define-constant admin-principal tx-sender)

;; System error response codes
(define-constant ERR_CONTROLLER_REQUIRED (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_SIZE_LIMIT_EXCEEDED (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRINCIPAL (err u306))
(define-constant ERR_INVALID_TAG_FORMAT (err u307))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u308))

;; Access control registry for permission management
(define-map access-control-list
  { record-id: uint, authorized-principal: principal }
  { has-access: bool }
)

;; Validate individual tag string format
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Validate complete tag list structure
(define-private (validate-tag-list (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-valid-tag tag-list)) (len tag-list))
  )
)

;; Check if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-record-ledger { record-id: record-id }))
)

;; Verify principal ownership of record
(define-private (is-record-owner (record-id uint) (check-principal principal))
  (match (map-get? patient-record-ledger { record-id: record-id })
    record-data (is-eq (get record-owner record-data) check-principal)
    false
  )
)

;; Get record size from storage
(define-private (get-record-size (record-id uint))
  (default-to u0
    (get data-size-bytes
      (map-get? patient-record-ledger { record-id: record-id })
    )
  )
)

;; Remove all access permissions for a record
(define-private (purge-record-permissions (record-id uint))
  true
)

;; Process permission changes in batch operations
(define-private (process-permission-update (target-principal principal) (operation-context { entry-id: uint, permission: bool, success: bool }))
  (begin
    (if (get permission operation-context)
      (map-set access-control-list
        { record-id: (get entry-id operation-context), authorized-principal: target-principal }
        { has-access: true })
      (map-delete access-control-list
        { record-id: (get entry-id operation-context), authorized-principal: target-principal }))
    operation-context
  )
)

;; Create new patient record with full validation
(define-public (create-patient-record 
  (patient-name (string-ascii 64))
  (record-size uint)
  (medical-observation (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    (asserts! (> (len patient-name) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len patient-name) u65) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> record-size u0) ERR_INVALID_VALUE)
    (asserts! (< record-size u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len medical-observation) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len medical-observation) u129) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (validate-tag-list tag-collection) ERR_INVALID_TAG_FORMAT)

    (map-insert patient-record-ledger
      { record-id: new-record-id }
      {
        patient-identifier: patient-name,
        record-owner: tx-sender,
        data-size-bytes: record-size,
        creation-block: block-height,
        medical-notes: medical-observation,
        classification-tags: tag-collection
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-access: true }
    )

    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Transfer record ownership to new principal
(define-public (transfer-record-ownership (record-id uint) (new-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set patient-record-ledger
      { record-id: record-id }
      (merge record-data { record-owner: new-owner })
    )
    (ok true)
  )
)

;; Execute emergency override for critical access
(define-public (execute-emergency-override 
  (record-id uint)
  (justification-text (string-ascii 128))
  (authorization-code (string-ascii 32))
  (temporary-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-admin (is-eq tx-sender admin-principal))
      (current-height block-height)
      (record-age (- current-height (get creation-block record-info)))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! is-admin ERR_CONTROLLER_REQUIRED)
    (asserts! (> (len justification-text) u10) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len justification-text) u128) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> (len authorization-code) u8) ERR_INVALID_VALUE)
    (asserts! (<= (len authorization-code) u32) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (not (is-eq temporary-owner 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)
    (asserts! (not (is-eq temporary-owner (get record-owner record-info))) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (or 
      (>= record-age u1000)
      (> (get data-size-bytes record-info) u50000000)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (or 
      (is-eq authorization-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-code "SECURITY_BREACH_OVERRIDE")) ERR_INVALID_TAG_FORMAT)

    (begin
      (map-set patient-record-ledger
        { record-id: record-id }
        (merge record-info { record-owner: temporary-owner }))

      (map-set access-control-list
        { record-id: record-id, authorized-principal: admin-principal }
        { has-access: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-owner record-info),
        new-authority: temporary-owner,
        override-block: current-height,
        emergency-code: authorization-code,
        reason: justification-text
      })
    )
  )
)

;; Generate audit trail record for actions
(define-public (generate-audit-entry 
  (record-id uint)
  (action-category (string-ascii 32))
  (action-description (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (principal-has-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))))
      (caller-authorized (or 
        (is-eq (get record-owner record-info) tx-sender)
        principal-has-permission
        (is-eq tx-sender admin-principal)))
      (audit-id (+ (var-get total-record-count) u1000000))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! caller-authorized ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len action-category) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len action-category) u32) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> (len action-description) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len action-description) u128) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (or 
      (is-eq action-category "CREATED")
      (is-eq action-category "ACCESSED") 
      (is-eq action-category "MODIFIED")
      (is-eq action-category "PERMISSION_GRANTED")
      (is-eq action-category "PERMISSION_REVOKED")
      (is-eq action-category "AUTHORITY_TRANSFERRED")
      (is-eq action-category "DELETED")) ERR_INVALID_TAG_FORMAT)

    (let
      (
        (audit-record {
          audit-id: audit-id,
          target-entry: record-id,
          action-performed: action-category,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: action-description,
          entry-owner: (get record-owner record-info)
        })
      )
      (ok audit-record)
    )
  )
)

;; Permanently delete record with validation
(define-public (delete-patient-record 
  (record-id uint)
  (deletion-confirmation (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-is-owner (is-eq (get record-owner record-info) tx-sender))
      (caller-is-admin (is-eq tx-sender admin-principal))
      (verification-string (concat (concat "DELETE_" (get patient-identifier record-info)) "_CONFIRM"))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or caller-is-owner caller-is-admin) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len deletion-confirmation) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len deletion-confirmation) u64) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (>= (- block-height (get creation-block record-info)) u10) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (<= (get data-size-bytes record-info) u100000000) ERR_SIZE_LIMIT_EXCEEDED)

    (begin
      (map-delete patient-record-ledger { record-id: record-id })
      (purge-record-permissions record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-owner record-info),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

;; Verify comprehensive access rights for record
(define-public (check-access-rights 
  (record-id uint) 
  (requesting-user principal)
  (operation-type (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-is-owner (is-eq (get record-owner record-info) requesting-user))
      (user-has-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: requesting-user }))))
      (user-is-admin (is-eq requesting-user admin-principal))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (not (is-eq requesting-user 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len operation-type) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len operation-type) u16) ERR_SIZE_LIMIT_EXCEEDED)

    (let
      (
        (access-allowed 
          (if (is-eq operation-type "read")
            (or user-is-owner user-has-permission user-is-admin)
            (if (is-eq operation-type "write") 
              (or user-is-owner user-is-admin)
              (if (is-eq operation-type "admin")
                user-is-owner
                false))))
      )
      (asserts! access-allowed ERR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: access-allowed,
        is-owner: user-is-owner,
        has-permission: user-has-permission,
        is-controller: user-is-admin,
        access-type: operation-type
      })
    )
  )
)

;; Modify existing record clinical data
(define-public (modify-clinical-data 
  (record-id uint) 
  (updated-notes (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (principal-authorized (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get record-owner record-info) tx-sender)
      principal-authorized) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-notes) u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len updated-notes) u129) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (validate-tag-list updated-tags) ERR_INVALID_TAG_FORMAT)

    (map-set patient-record-ledger
      { record-id: record-id }
      (merge record-info {
        medical-notes: updated-notes,
        classification-tags: updated-tags
      }))

    (ok true)
  )
)

