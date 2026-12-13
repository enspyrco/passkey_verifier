// The two ceremonies on a server, with storage and transport left out.

import 'package:checked_json/checked_json.dart';
import 'package:passkey_verifier/passkey_verifier.dart';

/// Stands in for the app's real certificate fingerprint.
final signingCertificateSha256 = List.filled(32, 0);

final verifier = PasskeyVerifier(
  relyingPartyId: RelyingPartyId.parse('example.com')!,
  origins: {
    // A website, and an iOS app whose associated domain is example.com.
    Origin.parse('https://example.com')!,
    // An Android app, named by its signing certificate's SHA-256 (the
    // 32 bytes `keytool -list` shows as SHA256).
    Origin.androidApp(signingCertificateSha256)!,
  },
);

/// Finishes a registration whose options carried [challenge].
JsonObject? finishRegistration(JsonObject response, Challenge challenge) {
  switch (verifier.verifyRegistration(
    response,
    challenge: challenge,
    requireUserVerification: true,
  )) {
    case RegistrationVerified(:final passkey):
      return passkey.toJson(); // store this against the user
    case RegistrationFailure failure:
      print('registration refused: $failure');
      return null;
  }
}

/// Finishes a sign-in whose options carried [challenge], given a way to
/// look up a stored passkey by its credential ID.
bool finishSignIn(
  JsonObject response,
  Challenge challenge,
  JsonObject? Function(List<int> credentialId) storedPasskey,
) {
  final id = PasskeyVerifier.credentialIdOf(response);
  final stored = id == null ? null : storedPasskey(id);
  if (stored == null) return false;

  final result = verifier.verifyAuthentication(
    response,
    challenge: challenge,
    passkey: Passkey.fromJson(stored),
    requireUserVerification: true,
  );
  return switch (result) {
    // Store passkey.toJson() in place of the old one: its sign count moved.
    AuthenticationVerified() => true,
    SignCountNotIncreased() => false, // possibly a cloned authenticator
    AuthenticationFailure() => false,
  };
}

void main() {
  final challenge = Challenge.random();
  print('send this challenge in the options: $challenge');
}
