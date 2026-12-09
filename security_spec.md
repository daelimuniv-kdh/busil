# Security Specification: Lost & Found Management (`lostItems`)

## 1. Data Invariants
1. **Identity Integrity**: Every `lostItems` document must have `ownerId == request.auth.uid`, and `request.auth != null && request.auth.token.email_verified == true`.
2. **Initial Status Enforcement**: A newly created `LostItem` must always start with `status == "보관중"`.
3. **Terminal State Locking**: Once a `LostItem` has `status == "반환완료"`, no further updates are permitted. Updates can only transition `status` from `"보관중"` to `"반환완료"` and may only modify `['status', 'updatedAt']`.
4. **Immutable Fields**: `ownerId`, `createdAt`, `itemName`, `category`, and `foundLocation` cannot be modified after creation.
5. **Temporal Integrity**: `createdAt` on create and `updatedAt` on create/update must equal `request.time`.
6. **Strict Schema & Bounds**:
   - `itemName`: non-empty string, `1 <= size <= 100`
   - `category`: non-empty string, `1 <= size <= 50`
   - `foundLocation`: non-empty string, `1 <= size <= 120`
   - `status`: `'보관중'` or `'반환완료'`
   - No extra ("shadow") keys allowed (`hasOnly`).
7. **Scoped Queries**: `allow list` and `allow get` are strictly restricted to `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Create**: `auth: null`, valid `LostItem` -> `PERMISSION_DENIED`.
2. **Unverified Email Create**: `auth: { uid: 'u1', token: { email_verified: false } }` -> `PERMISSION_DENIED`.
3. **Identity Spoofing Create**: `auth.uid = 'u1'`, `ownerId: 'u2'` -> `PERMISSION_DENIED`.
4. **Initial Status Bypass**: `create` with `status: '반환완료'` -> `PERMISSION_DENIED`.
5. **Shadow Field Injection**: `create` with extra field `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Client Timestamp Forgery**: `create` with client-provided past/future `createdAt` != `request.time` -> `PERMISSION_DENIED`.
7. **Oversized Payload / Denial of Wallet**: `create` with `itemName` of 101+ chars -> `PERMISSION_DENIED`.
8. **ID Poisoning**: `create` at `/lostItems/bad$id!` -> `PERMISSION_DENIED`.
9. **Cross-User Read/List**: `auth.uid = 'u2'` attempting `get` or `list` on `u1`'s `LostItem` -> `PERMISSION_DENIED`.
10. **Terminal State Reversion**: `update` changing `status` from `'반환완료'` back to `'보관중'` -> `PERMISSION_DENIED`.
11. **Immutable Field Mutation**: `update` changing `itemName` or `ownerId` alongside `status` -> `PERMISSION_DENIED`.
12. **Type Poisoning Update**: `update` setting `status: 123` or `updatedAt` != `request.time` -> `PERMISSION_DENIED`.
