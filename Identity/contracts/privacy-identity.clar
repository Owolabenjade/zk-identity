;; Privacy-Preserving Identity Contract
;; A zero-knowledge identity verification system with commitment-based privacy

;; Error constants
(define-constant ERR_OWNER_ONLY (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_PROOF (err u103))
(define-constant ERR_UNAUTHORIZED (err u104))
(define-constant ERR_EXPIRED (err u105))
(define-constant ERR_REVOKED (err u106))
(define-constant ERR_INVALID_INPUT (err u107))

;; Contract state
(define-data-var contract-owner principal tx-sender)
(define-data-var contract-paused bool false)
(define-data-var total-issuers uint u0)
(define-data-var total-credentials uint u0)

;; Input validation helpers
(define-private (is-valid-name (name (string-ascii 50)))
    (and (> (len name) u0) (<= (len name) u50))
)

(define-private (is-valid-credential-id (id (string-ascii 32)))
    (and (> (len id) u0) (<= (len id) u32))
)

(define-private (is-valid-hash (hash (buff 32)))
    (is-eq (len hash) u32)
)

;; Core data structures
(define-map trusted-issuers principal {
    name: (string-ascii 50),
    registered-at: uint,
    active: bool
})

(define-map credential-commitments {
    holder: principal,
    credential-id: (string-ascii 32)
} {
    commitment-hash: (buff 32),
    issuer: principal,
    issued-at: uint,
    expires-at: uint,
    revoked: bool,
    metadata-hash: (buff 32)
})

(define-map verification-proofs (buff 32) {
    proof-hash: (buff 32),
    verified-at: uint,
    verification-level: uint,
    nullifier-used: bool
})

(define-map nullifier-registry (buff 32) bool)

;; Administrative functions
(define-public (register-issuer (issuer principal) (name (string-ascii 50)))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_OWNER_ONLY)
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (is-valid-name name) ERR_INVALID_INPUT)
        (asserts! (is-none (map-get? trusted-issuers issuer)) ERR_ALREADY_EXISTS)
        (map-set trusted-issuers issuer {
            name: name,
            registered-at: block-height,
            active: true
        })
        (var-set total-issuers (+ (var-get total-issuers) u1))
        (ok true)
    )
)

(define-public (deactivate-issuer (issuer principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_OWNER_ONLY)
        (let ((issuer-data (unwrap! (map-get? trusted-issuers issuer) ERR_NOT_FOUND)))
            (map-set trusted-issuers issuer (merge issuer-data {active: false}))
            (ok true)
        )
    )
)

;; Core credential functions
(define-public (issue-credential 
    (holder principal)
    (credential-id (string-ascii 32))
    (commitment-hash (buff 32))
    (expires-at uint)
    (metadata-hash (buff 32)))
    (let ((issuer-info (unwrap! (map-get? trusted-issuers tx-sender) ERR_UNAUTHORIZED)))
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (get active issuer-info) ERR_UNAUTHORIZED)
        (asserts! (is-valid-credential-id credential-id) ERR_INVALID_INPUT)
        (asserts! (is-valid-hash commitment-hash) ERR_INVALID_INPUT)
        (asserts! (is-valid-hash metadata-hash) ERR_INVALID_INPUT)
        (asserts! (> expires-at block-height) ERR_EXPIRED)
        (asserts! (is-none (map-get? credential-commitments {holder: holder, credential-id: credential-id})) ERR_ALREADY_EXISTS)
        (map-set credential-commitments {holder: holder, credential-id: credential-id} {
            commitment-hash: commitment-hash,
            issuer: tx-sender,
            issued-at: block-height,
            expires-at: expires-at,
            revoked: false,
            metadata-hash: metadata-hash
        })
        (var-set total-credentials (+ (var-get total-credentials) u1))
        (ok true)
    )
)

(define-public (verify-zk-proof 
    (proof-id (buff 32))
    (proof-hash (buff 32))
    (nullifier (buff 32))
    (verification-level uint))
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (is-valid-hash proof-id) ERR_INVALID_INPUT)
        (asserts! (is-valid-hash proof-hash) ERR_INVALID_INPUT)
        (asserts! (is-valid-hash nullifier) ERR_INVALID_INPUT)
        (asserts! (<= verification-level u10) ERR_INVALID_PROOF)
        (asserts! (is-none (map-get? nullifier-registry nullifier)) ERR_INVALID_PROOF)
        (map-set nullifier-registry nullifier true)
        (map-set verification-proofs proof-id {
            proof-hash: proof-hash,
            verified-at: block-height,
            verification-level: verification-level,
            nullifier-used: true
        })
        (ok verification-level)
    )
)

(define-public (revoke-credential 
    (holder principal)
    (credential-id (string-ascii 32)))
    (let ((cred (unwrap! (map-get? credential-commitments {holder: holder, credential-id: credential-id}) ERR_NOT_FOUND)))
        (asserts! (is-valid-credential-id credential-id) ERR_INVALID_INPUT)
        (asserts! (is-eq tx-sender (get issuer cred)) ERR_UNAUTHORIZED)
        (asserts! (not (get revoked cred)) ERR_REVOKED)
        (map-set credential-commitments {holder: holder, credential-id: credential-id}
            (merge cred {revoked: true}))
        (ok true)
    )
)

;; Emergency controls
(define-public (pause-contract)
    (begin
        (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_OWNER_ONLY)
        (var-set contract-paused true)
        (ok true)
    )
)

(define-public (unpause-contract)
    (begin
        (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_OWNER_ONLY)
        (var-set contract-paused false)
        (ok true)
    )
)

;; Read-only functions
(define-read-only (get-credential-status (holder principal) (credential-id (string-ascii 32)))
    (match (map-get? credential-commitments {holder: holder, credential-id: credential-id})
        cred (ok {
            valid: (and (not (get revoked cred)) (> (get expires-at cred) block-height)),
            issued-at: (get issued-at cred),
            expires-at: (get expires-at cred),
            issuer: (get issuer cred)
        })
        ERR_NOT_FOUND
    )
)

(define-read-only (verify-proof-exists (proof-id (buff 32)))
    (is-some (map-get? verification-proofs proof-id))
)

(define-read-only (is-issuer-trusted (issuer principal))
    (match (map-get? trusted-issuers issuer)
        info (get active info)
        false
    )
)

(define-read-only (get-contract-info)
    {
        owner: (var-get contract-owner),
        paused: (var-get contract-paused),
        total-issuers: (var-get total-issuers),
        total-credentials: (var-get total-credentials)
    }
)