;; Donor Identity Protection Smart Contract
;; Protects donor privacy while maintaining donation transparency and verification

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-amount (err u104))
(define-constant err-invalid-input (err u105))
(define-constant err-donor-not-registered (err u106))
(define-constant err-campaign-not-active (err u107))
(define-constant err-insufficient-balance (err u108))
(define-constant err-transfer-failed (err u109))

;; Data Variables
(define-data-var total-donors uint u0)
(define-data-var total-donations uint u0)
(define-data-var total-amount-donated uint u0)
(define-data-var contract-active bool true)
(define-data-var minimum-donation uint u1000000) ;; 1 STX in microSTX

;; Data Maps

;; Donor registry with hashed identity
(define-map donors
    { donor-id: uint }
    {
        identity-hash: (buff 32),
        registered-at: uint,
        total-donated: uint,
        donation-count: uint,
        is-verified: bool,
        is-active: bool
    }
)

;; Mapping principal to donor-id for authenticated access
(define-map principal-to-donor
    { principal: principal }
    { donor-id: uint }
)

;; Anonymous donation records
(define-map donations
    { donation-id: uint }
    {
        donor-id: uint,
        campaign-id: uint,
        amount: uint,
        timestamp: uint,
        is-anonymous: bool,
        memo-hash: (optional (buff 32))
    }
)

;; Campaign registry
(define-map campaigns
    { campaign-id: uint }
    {
        beneficiary: principal,
        target-amount: uint,
        collected-amount: uint,
        start-block: uint,
        end-block: uint,
        is-active: bool,
        allow-anonymous: bool
    }
)

;; Donor verification requests
(define-map verification-requests
    { donor-id: uint }
    {
        requested-at: uint,
        verified-by: (optional principal),
        verification-hash: (optional (buff 32))
    }
)

;; Access control for authorized verifiers
(define-map authorized-verifiers
    { verifier: principal }
    { is-active: bool }
)

;; Campaign counter
(define-data-var campaign-counter uint u0)

;; Donation counter
(define-data-var donation-counter uint u0)

;; Helper Functions

;; Check if caller is contract owner
(define-private (is-contract-owner)
    (is-eq tx-sender contract-owner)
)

;; Check if verifier is authorized
(define-private (is-authorized-verifier (verifier principal))
    (default-to false 
        (get is-active (map-get? authorized-verifiers { verifier: verifier }))
    )
)

;; Validate identity hash format
(define-private (is-valid-hash (hash (buff 32)))
    (is-eq (len hash) u32)
)

;; Validate memo hash if provided
(define-private (is-valid-memo-hash (memo-hash (optional (buff 32))))
    (match memo-hash
        hash (is-eq (len hash) u32)
        true
    )
)

;; Public Functions

;; Register as a donor with protected identity
(define-public (register-donor (identity-salt (buff 32)))
    (let
        (
            (donor-id (+ (var-get total-donors) u1))
            (validated-salt identity-salt)
            (identity-hash (keccak256 (concat (unwrap-panic (to-consensus-buff? tx-sender)) validated-salt)))
            (existing-donor (map-get? principal-to-donor { principal: tx-sender }))
        )
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-none existing-donor) err-already-exists)
        (asserts! (is-valid-hash identity-salt) err-invalid-input)
        
        ;; Store donor information with validated hash
        (map-set donors
            { donor-id: donor-id }
            {
                identity-hash: identity-hash,
                registered-at: stacks-block-height,
                total-donated: u0,
                donation-count: u0,
                is-verified: false,
                is-active: true
            }
        )
        
        ;; Map principal to donor ID
        (map-set principal-to-donor
            { principal: tx-sender }
            { donor-id: donor-id }
        )
        
        ;; Increment total donors
        (var-set total-donors donor-id)
        
        (ok donor-id)
    )
)

;; Create a donation campaign
(define-public (create-campaign 
    (target-amount uint)
    (duration uint)
    (allow-anonymous bool))
    (let
        (
            (campaign-id (+ (var-get campaign-counter) u1))
        )
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (> target-amount u0) err-invalid-amount)
        (asserts! (> duration u0) err-invalid-input)
        
        (map-set campaigns
            { campaign-id: campaign-id }
            {
                beneficiary: tx-sender,
                target-amount: target-amount,
                collected-amount: u0,
                start-block: stacks-block-height,
                end-block: (+ stacks-block-height duration),
                is-active: true,
                allow-anonymous: allow-anonymous
            }
        )
        
        (var-set campaign-counter campaign-id)
        (ok campaign-id)
    )
)

;; Make an anonymous donation
(define-public (donate-anonymous 
    (campaign-id uint)
    (amount uint)
    (memo-hash (optional (buff 32))))
    (let
        (
            (validated-campaign-id campaign-id)
            (validated-memo-hash memo-hash)
            (donor-data (map-get? principal-to-donor { principal: tx-sender }))
            (campaign (unwrap! (map-get? campaigns { campaign-id: validated-campaign-id }) err-not-found))
            (donor-id (get donor-id (unwrap! donor-data err-donor-not-registered)))
            (donor-info (unwrap! (map-get? donors { donor-id: donor-id }) err-not-found))
            (donation-id (+ (var-get donation-counter) u1))
        )
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (> validated-campaign-id u0) err-invalid-input)
        (asserts! (is-valid-memo-hash validated-memo-hash) err-invalid-input)
        (asserts! (get is-active campaign) err-campaign-not-active)
        (asserts! (get allow-anonymous campaign) err-unauthorized)
        (asserts! (>= stacks-block-height (get start-block campaign)) err-campaign-not-active)
        (asserts! (<= stacks-block-height (get end-block campaign)) err-campaign-not-active)
        (asserts! (>= amount (var-get minimum-donation)) err-invalid-amount)
        (asserts! (get is-active donor-info) err-unauthorized)
        
        ;; Transfer funds to campaign beneficiary
        (unwrap! (stx-transfer? amount tx-sender (get beneficiary campaign)) err-transfer-failed)
        
        ;; Record donation with validated inputs
        (map-set donations
            { donation-id: donation-id }
            {
                donor-id: donor-id,
                campaign-id: validated-campaign-id,
                amount: amount,
                timestamp: stacks-block-height,
                is-anonymous: true,
                memo-hash: validated-memo-hash
            }
        )
        
        ;; Update donor stats
        (map-set donors
            { donor-id: donor-id }
            (merge donor-info {
                total-donated: (+ (get total-donated donor-info) amount),
                donation-count: (+ (get donation-count donor-info) u1)
            })
        )
        
        ;; Update campaign stats
        (map-set campaigns
            { campaign-id: validated-campaign-id }
            (merge campaign {
                collected-amount: (+ (get collected-amount campaign) amount)
            })
        )
        
        ;; Update global stats
        (var-set donation-counter donation-id)
        (var-set total-donations (+ (var-get total-donations) u1))
        (var-set total-amount-donated (+ (var-get total-amount-donated) amount))
        
        (ok donation-id)
    )
)

;; Make a transparent donation (identity not hidden from beneficiary)
(define-public (donate-transparent 
    (campaign-id uint)
    (amount uint))
    (let
        (
            (validated-campaign-id campaign-id)
            (donor-data (map-get? principal-to-donor { principal: tx-sender }))
            (campaign (unwrap! (map-get? campaigns { campaign-id: validated-campaign-id }) err-not-found))
            (donor-id (get donor-id (unwrap! donor-data err-donor-not-registered)))
            (donor-info (unwrap! (map-get? donors { donor-id: donor-id }) err-not-found))
            (donation-id (+ (var-get donation-counter) u1))
        )
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (> validated-campaign-id u0) err-invalid-input)
        (asserts! (get is-active campaign) err-campaign-not-active)
        (asserts! (>= stacks-block-height (get start-block campaign)) err-campaign-not-active)
        (asserts! (<= stacks-block-height (get end-block campaign)) err-campaign-not-active)
        (asserts! (>= amount (var-get minimum-donation)) err-invalid-amount)
        (asserts! (get is-active donor-info) err-unauthorized)
        
        ;; Transfer funds
        (unwrap! (stx-transfer? amount tx-sender (get beneficiary campaign)) err-transfer-failed)
        
        ;; Record donation with validated campaign-id
        (map-set donations
            { donation-id: donation-id }
            {
                donor-id: donor-id,
                campaign-id: validated-campaign-id,
                amount: amount,
                timestamp: stacks-block-height,
                is-anonymous: false,
                memo-hash: none
            }
        )
        
        ;; Update donor stats
        (map-set donors
            { donor-id: donor-id }
            (merge donor-info {
                total-donated: (+ (get total-donated donor-info) amount),
                donation-count: (+ (get donation-count donor-info) u1)
            })
        )
        
        ;; Update campaign stats
        (map-set campaigns
            { campaign-id: validated-campaign-id }
            (merge campaign {
                collected-amount: (+ (get collected-amount campaign) amount)
            })
        )
        
        ;; Update global stats
        (var-set donation-counter donation-id)
        (var-set total-donations (+ (var-get total-donations) u1))
        (var-set total-amount-donated (+ (var-get total-amount-donated) amount))
        
        (ok donation-id)
    )
)

;; Request donor verification
(define-public (request-verification)
    (let
        (
            (donor-data (unwrap! (map-get? principal-to-donor { principal: tx-sender }) err-donor-not-registered))
            (donor-id (get donor-id donor-data))
            (donor-info (unwrap! (map-get? donors { donor-id: donor-id }) err-not-found))
        )
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (get is-active donor-info) err-unauthorized)
        (asserts! (not (get is-verified donor-info)) err-already-exists)
        
        (map-set verification-requests
            { donor-id: donor-id }
            {
                requested-at: stacks-block-height,
                verified-by: none,
                verification-hash: none
            }
        )
        
        (ok true)
    )
)

;; Verify a donor (only authorized verifiers)
(define-public (verify-donor (donor-id uint) (verification-hash (buff 32)))
    (let
        (
            (validated-donor-id donor-id)
            (validated-hash verification-hash)
            (donor-info (unwrap! (map-get? donors { donor-id: validated-donor-id }) err-not-found))
            (verification-req (unwrap! (map-get? verification-requests { donor-id: validated-donor-id }) err-not-found))
        )
        (asserts! (is-authorized-verifier tx-sender) err-unauthorized)
        (asserts! (> validated-donor-id u0) err-invalid-input)
        (asserts! (is-valid-hash validated-hash) err-invalid-input)
        (asserts! (get is-active donor-info) err-unauthorized)
        (asserts! (not (get is-verified donor-info)) err-already-exists)
        
        ;; Update donor verification status
        (map-set donors
            { donor-id: validated-donor-id }
            (merge donor-info { is-verified: true })
        )
        
        ;; Update verification request
        (map-set verification-requests
            { donor-id: validated-donor-id }
            (merge verification-req {
                verified-by: (some tx-sender),
                verification-hash: (some validated-hash)
            })
        )
        
        (ok true)
    )
)

;; Close a campaign
(define-public (close-campaign (campaign-id uint))
    (let
        (
            (validated-campaign-id campaign-id)
            (campaign (unwrap! (map-get? campaigns { campaign-id: validated-campaign-id }) err-not-found))
        )
        (asserts! (> validated-campaign-id u0) err-invalid-input)
        (asserts! (is-eq tx-sender (get beneficiary campaign)) err-unauthorized)
        (asserts! (get is-active campaign) err-campaign-not-active)
        
        (map-set campaigns
            { campaign-id: validated-campaign-id }
            (merge campaign { is-active: false })
        )
        
        (ok true)
    )
)

;; Admin Functions

;; Add authorized verifier (owner only)
(define-public (add-verifier (verifier principal))
    (let
        (
            (validated-verifier verifier)
        )
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (not (is-eq validated-verifier contract-owner)) err-invalid-input)
        
        (map-set authorized-verifiers
            { verifier: validated-verifier }
            { is-active: true }
        )
        (ok true)
    )
)

;; Remove authorized verifier (owner only)
(define-public (remove-verifier (verifier principal))
    (let
        (
            (validated-verifier verifier)
            (existing-verifier (map-get? authorized-verifiers { verifier: verifier }))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (not (is-eq verifier contract-owner)) err-invalid-input)
        (asserts! (is-some existing-verifier) err-not-found)
        
        (map-set authorized-verifiers
            { verifier: validated-verifier }
            { is-active: false }
        )
        (ok true)
    )
)

;; Set minimum donation amount (owner only)
(define-public (set-minimum-donation (amount uint))
    (begin
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (> amount u0) err-invalid-amount)
        (var-set minimum-donation amount)
        (ok true)
    )
)

;; Toggle contract active status (owner only)
(define-public (set-contract-active (active bool))
    (begin
        (asserts! (is-contract-owner) err-owner-only)
        (var-set contract-active active)
        (ok true)
    )
)

;; Deactivate donor account (owner only - for abuse cases)
(define-public (deactivate-donor (donor-id uint))
    (let
        (
            (validated-donor-id donor-id)
            (donor-info (unwrap! (map-get? donors { donor-id: validated-donor-id }) err-not-found))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (> validated-donor-id u0) err-invalid-input)
        
        (map-set donors
            { donor-id: validated-donor-id }
            (merge donor-info { is-active: false })
        )
        
        (ok true)
    )
)

;; Read-Only Functions

;; Get donor information (without exposing identity hash)
(define-read-only (get-donor-info (donor-id uint))
    (let
        (
            (donor (unwrap! (map-get? donors { donor-id: donor-id }) err-not-found))
        )
        (ok {
            registered-at: (get registered-at donor),
            total-donated: (get total-donated donor),
            donation-count: (get donation-count donor),
            is-verified: (get is-verified donor),
            is-active: (get is-active donor)
        })
    )
)

;; Get donor ID from principal
(define-read-only (get-donor-id (caller principal))
    (ok (map-get? principal-to-donor { principal: caller }))
)

;; Get campaign information
(define-read-only (get-campaign-info (campaign-id uint))
    (ok (map-get? campaigns { campaign-id: campaign-id }))
)

;; Get donation information
(define-read-only (get-donation-info (donation-id uint))
    (ok (map-get? donations { donation-id: donation-id }))
)

;; Get contract statistics
(define-read-only (get-contract-stats)
    (ok {
        total-donors: (var-get total-donors),
        total-donations: (var-get total-donations),
        total-amount-donated: (var-get total-amount-donated),
        contract-active: (var-get contract-active),
        minimum-donation: (var-get minimum-donation)
    })
)

;; Verify donor identity hash (for self-verification)
(define-read-only (verify-identity-hash (donor-id uint) (identity-salt (buff 32)))
    (let
        (
            (donor (unwrap! (map-get? donors { donor-id: donor-id }) err-not-found))
            (computed-hash (keccak256 (concat (unwrap-panic (to-consensus-buff? tx-sender)) identity-salt)))
        )
        (ok (is-eq (get identity-hash donor) computed-hash))
    )
)

;; Check if verifier is authorized
(define-read-only (is-verifier-authorized (verifier principal))
    (ok (is-authorized-verifier verifier))
)

;; Get campaign donation count
(define-read-only (get-campaign-donation-count (campaign-id uint))
    (let
        (
            (campaign (unwrap! (map-get? campaigns { campaign-id: campaign-id }) err-not-found))
        )
        (ok (get collected-amount campaign))
    )
)