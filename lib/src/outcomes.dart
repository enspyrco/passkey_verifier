// Every reason a ceremony is refused. A reason both ceremonies share
// implements both failure types, so a switch over either is checked whole.

part of 'verifier.dart';

/// What verifying a registration response gave: a passkey, or why not.
sealed class RegistrationResult {}

/// What verifying an authentication response gave: the updated passkey,
/// or why not.
sealed class AuthenticationResult {}

/// The response checked out; [passkey] is the credential to store.
final class RegistrationVerified implements RegistrationResult {
  RegistrationVerified._(this.passkey);
  final Passkey passkey;
}

/// The response checked out. [passkey] carries the new sign count and
/// backup state, to store in place of the old one.
final class AuthenticationVerified implements AuthenticationResult {
  AuthenticationVerified._({
    required this.passkey,
    required this.userVerified,
    required this.userHandle,
  });
  final Passkey passkey;

  /// Whether the authenticator verified the user this time.
  final bool userVerified;

  /// The `userHandle` the authenticator returned, if any: the `user.id`
  /// given when the passkey was created.
  final Uint8List? userHandle;
}

/// Why a registration response was refused.
sealed class RegistrationFailure implements RegistrationResult {}

/// Why an authentication response was refused.
sealed class AuthenticationFailure implements AuthenticationResult {}

/// A reason either ceremony can be refused for.
sealed class CeremonyFailure
    implements RegistrationFailure, AuthenticationFailure {}

/// The response is not the JSON shape navigator.credentials returns.
final class MalformedResponse extends CeremonyFailure {
  MalformedResponse(this.cause);

  /// Names the field that was wrong, never what the client sent.
  final JsonFieldException cause;

  @override
  String toString() => 'MalformedResponse(${cause.message})';
}

/// `id` is not the base64url form of `rawId`.
final class IdDoesNotMatchRawId extends CeremonyFailure {
  @override
  String toString() => 'IdDoesNotMatchRawId';
}

/// `type` is not `public-key`.
final class NotAPublicKeyCredential extends CeremonyFailure {
  @override
  String toString() => 'NotAPublicKeyCredential';
}

/// clientDataJSON is not JSON, or lacks `type`, `challenge` or `origin`.
final class MalformedClientData extends CeremonyFailure {
  @override
  String toString() => 'MalformedClientData';
}

/// clientDataJSON names the other ceremony, or neither.
final class UnexpectedClientDataType extends CeremonyFailure {
  UnexpectedClientDataType(this.expected);
  final ClientDataType expected;

  @override
  String toString() =>
      'UnexpectedClientDataType(expected: ${expected.wireName})';
}

/// The signed challenge is not the one this ceremony issued.
final class ChallengeMismatch extends CeremonyFailure {
  @override
  String toString() => 'ChallengeMismatch';
}

/// The ceremony came from an origin the verifier does not expect.
final class UnexpectedOrigin extends CeremonyFailure {
  UnexpectedOrigin(this.received);

  /// The client's origin, which shows the Android app's
  /// `android:apk-key-hash:` value when that is the one left out.
  final String received;

  @override
  String toString() => 'UnexpectedOrigin($received)';
}

/// clientDataJSON says the ceremony ran in a cross-origin iframe.
final class CrossOriginCeremony extends CeremonyFailure {
  @override
  String toString() => 'CrossOriginCeremony';
}

/// The authenticator data is too short, or its parts don't add up.
final class MalformedAuthenticatorData extends CeremonyFailure {
  @override
  String toString() => 'MalformedAuthenticatorData';
}

/// The authenticator data is for a different relying party ID.
final class RelyingPartyIdMismatch extends CeremonyFailure {
  @override
  String toString() => 'RelyingPartyIdMismatch';
}

/// The UP flag is clear.
final class UserNotPresent extends CeremonyFailure {
  @override
  String toString() => 'UserNotPresent';
}

/// The UV flag is clear and the verifier asked for it.
final class UserNotVerified extends CeremonyFailure {
  @override
  String toString() => 'UserNotVerified';
}

/// The BS flag is set without BE: backed up, yet unable to be.
final class ImpossibleBackupState extends CeremonyFailure {
  @override
  String toString() => 'ImpossibleBackupState';
}

/// attestationObject is not CBOR with `fmt`, `attStmt` and `authData`.
final class MalformedAttestationObject implements RegistrationFailure {
  @override
  String toString() => 'MalformedAttestationObject';
}

/// An attestation format other than `none`.
final class UnsupportedAttestationFormat implements RegistrationFailure {
  UnsupportedAttestationFormat(this.format);
  final String format;

  @override
  String toString() => 'UnsupportedAttestationFormat($format)';
}

/// A `none` attestation whose statement is not empty.
final class NoneAttestationWithStatement implements RegistrationFailure {
  @override
  String toString() => 'NoneAttestationWithStatement';
}

/// The AT flag is clear, so there is no credential to register.
final class NoAttestedCredential implements RegistrationFailure {
  @override
  String toString() => 'NoAttestedCredential';
}

/// The credential ID is empty, over 1023 bytes, or not the response's
/// `rawId`.
final class InvalidCredentialId implements RegistrationFailure {
  @override
  String toString() => 'InvalidCredentialId';
}

/// The credential public key is not one this package verifies with.
final class CredentialPublicKeyRefused implements RegistrationFailure {
  CredentialPublicKeyRefused(this.refusal);
  final PublicKeyRefusal refusal;

  @override
  String toString() => 'CredentialPublicKeyRefused($refusal)';
}

/// The response's `rawId` is not the stored passkey's ID.
final class CredentialIdMismatch implements AuthenticationFailure {
  @override
  String toString() => 'CredentialIdMismatch';
}

/// The signature counter did not go up, which can mean a cloned
/// authenticator. Passkeys that always report 0 never trip this.
final class SignCountNotIncreased implements AuthenticationFailure {
  SignCountNotIncreased({required this.received, required this.stored});
  final int received;
  final int stored;

  @override
  String toString() =>
      'SignCountNotIncreased(received: $received, stored: $stored)';
}

/// The signature does not verify against the stored public key.
final class InvalidSignature implements AuthenticationFailure {
  @override
  String toString() => 'InvalidSignature';
}
