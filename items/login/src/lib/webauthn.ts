// Passkey sign-in: Konklav's options (webauthn-rs' JSON, binary fields in
// base64url) to `navigator.credentials.get` and the assertion back.

import { decode, encode } from "./base64url";

interface Descriptor {
  type: string;
  id: string;
  transports?: string[];
}

export interface RequestOptionsJson {
  publicKey: {
    challenge: string;
    timeout?: number;
    rpId?: string;
    allowCredentials?: Descriptor[];
    userVerification?: UserVerificationRequirement;
    hints?: string[];
    extensions?: Record<string, unknown>;
  };
  mediation?: CredentialMediationRequirement;
}

export function supported(): boolean {
  return typeof window !== "undefined" && "PublicKeyCredential" in window && !!navigator.credentials;
}

/** The options as WebAuthn wants them, with binary fields decoded. */
export function requestOptions(json: RequestOptionsJson): PublicKeyCredentialRequestOptions {
  const { challenge, allowCredentials, timeout, rpId, userVerification } = json.publicKey;
  return {
    challenge: decode(challenge),
    timeout,
    rpId,
    userVerification,
    allowCredentials: allowCredentials?.map((descriptor) => ({
      type: "public-key",
      id: decode(descriptor.id),
      transports: descriptor.transports as AuthenticatorTransport[] | undefined,
    })),
  };
}

/** An assertion in the JSON form Konklav (webauthn-rs) reads. */
export function assertionJson(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: encode(response.authenticatorData),
      clientDataJSON: encode(response.clientDataJSON),
      signature: encode(response.signature),
      userHandle: response.userHandle ? encode(response.userHandle) : null,
    },
    extensions: credential.getClientExtensionResults?.() ?? {},
  };
}

/**
 * Whether the browser offers passkeys in a field's autofill (conditional
 * mediation, `autocomplete="… webauthn"`).
 */
export async function autofillSupported(): Promise<boolean> {
  if (!supported()) return false;
  try {
    return (await PublicKeyCredential.isConditionalMediationAvailable?.()) === true;
  } catch {
    return false;
  }
}

/**
 * Asks the browser for a passkey; null when the person cancels or `signal`
 * aborts. With `conditional`, the browser offers passkeys in autofill
 * instead of a dialog, and waits until one is chosen.
 */
export async function getAssertion(
  json: RequestOptionsJson,
  { conditional = false, signal }: { conditional?: boolean; signal?: AbortSignal } = {},
): Promise<Record<string, unknown> | null> {
  try {
    const credential = (await navigator.credentials.get({
      publicKey: requestOptions(json),
      ...(conditional ? { mediation: "conditional" as CredentialMediationRequirement } : {}),
      signal,
    })) as PublicKeyCredential | null;
    return credential ? assertionJson(credential) : null;
  } catch (error) {
    if (error instanceof DOMException && (error.name === "NotAllowedError" || error.name === "AbortError")) {
      return null;
    }
    throw error;
  }
}

export interface CreationOptionsJson {
  publicKey: {
    challenge: string;
    rp: PublicKeyCredentialRpEntity;
    user: { id: string; name: string; displayName: string };
    pubKeyCredParams: PublicKeyCredentialParameters[];
    timeout?: number;
    attestation?: AttestationConveyancePreference;
    excludeCredentials?: Descriptor[];
    authenticatorSelection?: AuthenticatorSelectionCriteria;
    hints?: string[];
    extensions?: Record<string, unknown>;
  };
}

/** Registration options as WebAuthn wants them, with binary fields decoded. */
export function creationOptions(json: CreationOptionsJson): PublicKeyCredentialCreationOptions {
  const key = json.publicKey;
  return {
    challenge: decode(key.challenge),
    rp: key.rp,
    user: { id: decode(key.user.id), name: key.user.name, displayName: key.user.displayName },
    pubKeyCredParams: key.pubKeyCredParams,
    timeout: key.timeout,
    attestation: key.attestation,
    authenticatorSelection: key.authenticatorSelection,
    excludeCredentials: key.excludeCredentials?.map((descriptor) => ({
      type: "public-key",
      id: decode(descriptor.id),
      transports: descriptor.transports as AuthenticatorTransport[] | undefined,
    })),
  };
}

/** An attestation in the JSON form Konklav (webauthn-rs) reads. */
export function attestationJson(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: encode(response.attestationObject),
      clientDataJSON: encode(response.clientDataJSON),
      transports: response.getTransports?.() ?? [],
    },
    extensions: credential.getClientExtensionResults?.() ?? {},
  };
}

/** Asks the browser to create a passkey; null when the person cancels. */
export async function createCredential(json: CreationOptionsJson): Promise<Record<string, unknown> | null> {
  try {
    const credential = (await navigator.credentials.create({
      publicKey: creationOptions(json),
    })) as PublicKeyCredential | null;
    return credential ? attestationJson(credential) : null;
  } catch (error) {
    if (error instanceof DOMException && (error.name === "NotAllowedError" || error.name === "AbortError")) {
      return null;
    }
    throw error;
  }
}
