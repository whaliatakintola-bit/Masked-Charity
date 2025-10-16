# Donor Identity Protection Smart Contract

## Overview

The Donor Identity Protection Smart Contract is a privacy-focused donation platform built on the Stacks blockchain. It enables donors to contribute to campaigns while maintaining their anonymity through cryptographic identity hashing, ensuring transparency in donation amounts while protecting donor privacy.

## Features

- **Privacy-First Design**: Donor identities are protected using cryptographic hashing (Keccak-256)
- **Flexible Donation Options**: Support for both anonymous and transparent donations
- **Campaign Management**: Create and manage fundraising campaigns with customizable parameters
- **Donor Verification System**: Optional verification process for establishing donor credibility
- **Access Control**: Role-based permissions for verifiers and administrators
- **Comprehensive Statistics**: Track donations, campaigns, and donor activity
- **Security Controls**: Built-in validation, authorization checks, and circuit breakers

## Contract Architecture

### Data Structures

#### Donors
Each donor has a unique ID and protected profile:
- Identity hash (Keccak-256 of principal + salt)
- Registration timestamp
- Total donated amount
- Number of donations
- Verification status
- Active status

#### Campaigns
Campaigns contain fundraising information:
- Beneficiary principal
- Target and collected amounts
- Start and end blocks
- Active status
- Anonymous donation settings

#### Donations
Each donation records:
- Donor ID (not directly linkable to identity)
- Campaign ID
- Amount
- Timestamp
- Anonymity flag
- Optional memo hash

### Constants

**Error Codes:**
- `u100`: Owner-only operation
- `u101`: Resource not found
- `u102`: Resource already exists
- `u103`: Unauthorized access
- `u104`: Invalid amount
- `u105`: Invalid input
- `u106`: Donor not registered
- `u107`: Campaign not active
- `u108`: Insufficient balance
- `u109`: Transfer failed

**Default Settings:**
- Minimum donation: 1 STX (1,000,000 microSTX)

## Public Functions

### Donor Operations

#### register-donor
```clarity
(register-donor (identity-salt (buff 32)))
```
Register as a new donor with a cryptographic identity hash.

**Parameters:**
- `identity-salt`: 32-byte buffer used for identity hashing

**Returns:** Donor ID

**Requirements:**
- Contract must be active
- Caller must not be already registered
- Valid 32-byte salt

#### request-verification
```clarity
(request-verification)
```
Submit a verification request for donor credibility.

**Requirements:**
- Must be registered donor
- Account must be active
- Not already verified

### Campaign Operations

#### create-campaign
```clarity
(create-campaign (target-amount uint) (duration uint) (allow-anonymous bool))
```
Create a new fundraising campaign.

**Parameters:**
- `target-amount`: Fundraising goal in microSTX
- `duration`: Campaign duration in blocks
- `allow-anonymous`: Whether to accept anonymous donations

**Returns:** Campaign ID

**Requirements:**
- Contract must be active
- Target amount greater than zero
- Duration greater than zero

#### close-campaign
```clarity
(close-campaign (campaign-id uint))
```
Close an active campaign (beneficiary only).

**Parameters:**
- `campaign-id`: ID of campaign to close

**Requirements:**
- Must be campaign beneficiary
- Campaign must be active

### Donation Operations

#### donate-anonymous
```clarity
(donate-anonymous (campaign-id uint) (amount uint) (memo-hash (optional (buff 32))))
```
Make an anonymous donation to a campaign.

**Parameters:**
- `campaign-id`: Target campaign ID
- `amount`: Donation amount in microSTX
- `memo-hash`: Optional 32-byte memo hash

**Requirements:**
- Registered donor with active status
- Campaign must be active and accept anonymous donations
- Campaign must be within active time window
- Amount must meet minimum donation threshold
- Valid memo hash if provided

#### donate-transparent
```clarity
(donate-transparent (campaign-id uint) (amount uint))
```
Make a transparent donation (identity visible to beneficiary).

**Parameters:**
- `campaign-id`: Target campaign ID
- `amount`: Donation amount in microSTX

**Requirements:**
- Registered donor with active status
- Campaign must be active
- Campaign must be within active time window
- Amount must meet minimum donation threshold

### Verification Operations

#### verify-donor
```clarity
(verify-donor (donor-id uint) (verification-hash (buff 32)))
```
Verify a donor's identity (authorized verifiers only).

**Parameters:**
- `donor-id`: ID of donor to verify
- `verification-hash`: 32-byte verification hash

**Requirements:**
- Caller must be authorized verifier
- Donor must exist and be active
- Donor must have pending verification request
- Not already verified

## Administrative Functions

### add-verifier
```clarity
(add-verifier (verifier principal))
```
Add an authorized verifier (owner only).

### remove-verifier
```clarity
(remove-verifier (verifier principal))
```
Remove an authorized verifier (owner only).

### set-minimum-donation
```clarity
(set-minimum-donation (amount uint))
```
Update the minimum donation amount (owner only).

### set-contract-active
```clarity
(set-contract-active (active bool))
```
Enable or disable the contract (owner only).

### deactivate-donor
```clarity
(deactivate-donor (donor-id uint))
```
Deactivate a donor account for abuse cases (owner only).

## Read-Only Functions

### get-donor-info
```clarity
(get-donor-info (donor-id uint))
```
Retrieve public donor information (excludes identity hash).

### get-donor-id
```clarity
(get-donor-id (caller principal))
```
Get donor ID associated with a principal.

### get-campaign-info
```clarity
(get-campaign-info (campaign-id uint))
```
Retrieve campaign details.

### get-donation-info
```clarity
(get-donation-info (donation-id uint))
```
Retrieve donation record.

### get-contract-stats
```clarity
(get-contract-stats)
```
Get global contract statistics.

### verify-identity-hash
```clarity
(verify-identity-hash (donor-id uint) (identity-salt (buff 32)))
```
Verify donor identity hash for self-verification.

### is-verifier-authorized
```clarity
(is-verifier-authorized (verifier principal))
```
Check if a principal is an authorized verifier.

### get-campaign-donation-count
```clarity
(get-campaign-donation-count (campaign-id uint))
```
Get total amount collected by a campaign.