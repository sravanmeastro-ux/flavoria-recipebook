# Security Specification: Flavoria Recipes Database

This document details the security model, strict validation invariants, and adversarial test case scenarios designed to protect the Flavoria recipes collection on Google Cloud Firestore.

## 1. Data Invariants & Zero-Trust Policies
To prevent unauthorized reads, invalid database insertions, ID spoofing, and Denial of Wallet (DoW) attacks, we define the following rules:

*   **Invariant 1 (Authenticated Writes)**: Only signed-in, email-verified users can create or modify recipes. Unauthenticated writes are rejected.
*   **Invariant 2 (Identity Binding)**: During recipe creation, the `authorId` property must strictly match the creator's verified `request.auth.uid`. No user can substitute another user's identity.
*   **Invariant 3 (Immutability of Heritage)**: Once a recipe is created, its `id`, `authorId`, `createdAt`, and `rating` cannot be changed by subsequent client updates. Only the creator (or an admin) can make fields edits.
*   **Invariant 4 (Strict Schema Validation)**: Every submitted document must conform exactly to string and number constraints (e.g. `prepTime` is integer >= 0, `name` is string of size <= 100, lists must be bounded to prevent wallet exhaustion).
*   **Invariant 5 (Default-Deny Catch-All)**: Any document path outside of explicit endpoints is closed (`allow read, write: if false;`).

---

## 2. The "Dirty Dozen" Vulnerability Payloads

The following 12 rogue payloads represent attempts to break security, identity, integrity, and state. The firestore security rules must reject each one:

### Scenario A: Identity Spoofing (UID Hijacking)
1.  **Payload 1: Author Impersonation**
    *   *Attack*: Attacker tries to post a recipe with an `authorId` belonging to an elegant, high-profile Chef.
    ```json
    {
      "name": "Spoofed Souffle",
      "authorId": "target_victim_chef_uid_123",
      "author": "Executive Chef"
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (auth.uid mismatched).

2.  **Payload 2: Stealing Ownership via Update**
    *   *Attack*: Attacker attempts to edit an existing recipe to modify its `authorId` to their own, trying to claim ownership.
    ```json
    {
      "authorId": "attacker_uid"
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`authorId` is immutable).

### Scenario B: Resource Poisoning & Denial of Wallet
3.  **Payload 3: String Bombing Title**
    *   *Attack*: Attacker submits a recipe where the title is an enormous 10MB string to exhaust database reading and bandwidth.
    ```json
    {
      "name": "[10MB string repeating 'A'...]",
      "cuisine": "Italian"
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`name.size() <= 100`).

4.  **Payload 4: Array Flooding (Unbounded Ingredients)**
    *   *Attack*: Attacker inserts a recipe containing 10,000 blank ingredients to cause query slow-downs.
    ```json
    {
      "ingredients": [ { "name": "sand", "qty": "1" }, ... 10000 times ]
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`ingredients.size() <= 100`).

### Scenario C: Temporal Integrity Violation
5.  **Payload 5: Backdated Creation Time**
    *   *Attack*: Attacker sets `createdAt` to a historical date (e.g., year 2000) to manipulate sorting or age records.
    ```json
    {
      "createdAt": "2000-01-01T00:00:00Z"
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`createdAt` must match server time: `request.time`).

6.  **Payload 6: Client-Provided Update Timestamp**
    *   *Attack*: Attacker sets `updatedAt` to a future timestamp (e.g., year 2035).
    ```json
    {
      "updatedAt": "2035-12-31T23:59:59Z"
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`updatedAt` must equal `request.time`).

### Scenario D: State and Value Shortcutting
7.  **Payload 7: Invalid Complexity Type**
    *   *Attack*: Attacker sets `difficulty` to a boolean or integer instead of an enum string.
    ```json
    {
      "difficulty": true
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`difficulty` must be string in ['Easy', 'Medium', 'Hard']).

8.  **Payload 8: Self-Rating Manipulation**
    *   *Attack*: Attacker inserts a recipe with `rating` pre-filled as `10.0` or `-5.0` to inflate scores.
    ```json
    {
      "rating": 10.0
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`rating` must be exactly 5.0 at creation or immutable).

9.  **Payload 9: Negative Servings and Prep Times**
    *   *Attack*: Attacker inputs `-10` servings or `-60` minutes prep time.
    ```json
    {
      "servings": -10,
      "prepTime": -60
    }
    ```
    *   *Result*: `PERMISSION_DENIED` (`servings >= 1` and `prepTime >= 0`).

### Scenario E: Unauthenticated and Indirect Paths
10. **Payload 10: Anonymous Writing attempt**
    *   *Attack*: Write to `recipes/doc123` with no credentials payload.
    *   *Result*: `PERMISSION_DENIED` (not signed in).

11. **Payload 11: Malformed Path ID Poisoning**
    *   *Attack*: Attacker maps a document with an ID containing malicious symbols and unicode injection `recipes/../admin/doc` or invalid strings over 128 chars.
    *   *Result*: `PERMISSION_DENIED` (checked by `isValidId`).

12. **Payload 12: Admin Role Self-Assignment**
    *   *Attack*: User attempts to write into a nonexistent `/admins/uid` path or attach an admin flag to high level structures.
    *   *Result*: `PERMISSION_DENIED` (restricted pathway).

---

## 3. Test Runner Design (`firestore.rules.test.ts`)
A complete TypeScript testing simulation using the official `@firebase/rules-unit-testing` framework.

```typescript
import {
  initializeTestEnvironment,
  RulesTestEnvironment
} from '@firebase/rules-unit-testing';
import { readFileSync } from 'fs';

let testEnv: RulesTestEnvironment;

beforeAll(async () => {
  testEnv = await initializeTestEnvironment({
    projectId: 'gen-lang-client-0929633981',
    firestore: {
      rules: readFileSync('firestore.rules', 'utf8')
    }
  });
});

afterAll(async () => {
  await testEnv.cleanup();
});

describe('Flavoria Security Rules Verification', () => {
  it('rejects unauthenticated creations', async () => {
    const unauthDb = testEnv.unauthenticatedContext().firestore();
    const recipeRef = unauthDb.collection('recipes').doc('test1');
    await expect(recipeRef.set({ name: 'Steal' })).rejects.toThrow();
  });

  it('rejects author spoofing attempts', async () => {
    const authDb = testEnv.authenticatedContext('attacker_uid').firestore();
    const recipeRef = authDb.collection('recipes').doc('test2');
    await expect(recipeRef.set({
      name: 'Fake Biryani',
      authorId: 'innocent_chef_uid',
      author: 'Innocent Chef',
      createdAt: new Date(),
      cuisine: 'Indian',
      difficulty: 'Easy',
      prepTime: 10,
      cookTime: 10,
      servings: 2,
      ingredients: [],
      steps: []
    })).rejects.toThrow();
  });
});
```
