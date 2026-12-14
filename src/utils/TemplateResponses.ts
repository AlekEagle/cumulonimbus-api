import type { SecondFactorType } from '../DB/SecondFactor.js';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';

export namespace Errors {
  export class InsufficientPermissions
    implements Cumulonimbus.Structures.Error
  {
    public readonly code = 'INSUFFICIENT_PERMISSIONS_ERROR';
    public readonly message: string = 'Insufficient Permissions';
  }

  export class EndpointRequiresSecondFactor
    implements Cumulonimbus.Structures.Error
  {
    public readonly code = 'ENDPOINT_REQUIRES_SECOND_FACTOR_ERROR';
    public readonly message: string = 'Endpoint Requires Second Factor';
  }

  export class InvalidUser implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_USER_ERROR';
    public readonly message: string = 'Invalid User';
  }

  export class UserRequiresSecondFactor
    implements Cumulonimbus.Structures.Error
  {
    public readonly code = 'USER_REQUIRES_SECOND_FACTOR_ERROR';
    public readonly message: string = 'User Requires Second Factor';
  }

  export class InvalidUsername implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_USERNAME_ERROR';
    public readonly message: string = 'Invalid Username';
  }

  export class InvalidSecondFactor implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_SECOND_FACTOR_ERROR';
    public readonly message: string = 'Invalid Second Factor';
  }

  export class InvalidSecondFactorMethod
    implements Cumulonimbus.Structures.Error
  {
    public readonly code = 'INVALID_SECOND_FACTOR_METHOD_ERROR';
    public readonly message: string = 'Invalid Second Factor Method';
  }

  export class InvalidSecondFactorResponse
    implements Cumulonimbus.Structures.Error
  {
    public readonly code = 'INVALID_SECOND_FACTOR_RESPONSE_ERROR';
    public readonly message: string = 'Invalid Second Factor Response';
  }

  export class SecondFactorChallengeRequired
    implements
      Cumulonimbus.Structures.Error,
      Cumulonimbus.Structures.SecondFactorChallenge
  {
    public readonly code = 'SECOND_FACTOR_CHALLENGE_REQUIRED_ERROR';
    public readonly message: string = 'Second Factor Challenge Required';
    constructor(
      public readonly token: string,
      public readonly exp: string,
      public readonly types: (SecondFactorType | 'backup')[],
      public readonly challenge?: PublicKeyCredentialRequestOptionsJSON,
    ) {}
  }

  export class InvalidPassword implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_PASSWORD_ERROR';
    public readonly message: string = 'Invalid Password';
  }

  export class InvalidEmail implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_EMAIL_ERROR';
    public readonly message: string = 'Invalid Email';
  }

  export class EmailNotVerified implements Cumulonimbus.Structures.Error {
    public readonly code = 'EMAIL_NOT_VERIFIED_ERROR';
    public readonly message: string = 'Email Not Verified';
  }

  export class EmailAlreadyVerified implements Cumulonimbus.Structures.Error {
    public readonly code = 'EMAIL_ALREADY_VERIFIED_ERROR';
    public readonly message: string = 'Email Already Verified';
  }

  export class InvalidVerificationToken
    implements Cumulonimbus.Structures.Error
  {
    public readonly code = 'INVALID_VERIFICATION_TOKEN_ERROR';
    public readonly message: string = 'Invalid Verification Token';
  }

  export class InvalidSession implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_SESSION_ERROR';
    public readonly message: string = 'Invalid Session';
  }

  export class InvalidDomain implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_DOMAIN_ERROR';
    public readonly message: string = 'Invalid Domain';
  }

  export class SubdomainTooLong implements Cumulonimbus.Structures.Error {
    public readonly code = 'SUBDOMAIN_TOO_LONG_ERROR';
    public readonly message: string = 'Subdomain Too Long';
  }

  export class InvalidFile implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_FILE_ERROR';
    public readonly message: string = 'Invalid File';
  }

  export class InvalidInstruction implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_INSTRUCTION_ERROR';
    public readonly message: string = 'Invalid Instruction';
  }

  export class InvalidLogLevel implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_LOGLEVEL_ERROR';
    public readonly message: string = 'Invalid LogLevel';
  }

  export class InvalidPermissionFlags implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_PERMISSION_FLAGS_ERROR';
    public readonly message: string = 'Invalid Permission Flags';
  }

  export class InvalidEndpoint implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_ENDPOINT_ERROR';
    public readonly message: string = 'Invalid Endpoint';
  }

  export class InvalidSubdomain implements Cumulonimbus.Structures.Error {
    public readonly code = 'INVALID_SUBDOMAIN_ERROR';
    public readonly message: string = 'Invalid Subdomain';
  }

  export class SubdomainNotAllowed implements Cumulonimbus.Structures.Error {
    public readonly code = 'SUBDOMAIN_NOT_ALLOWED_ERROR';
    public readonly message: string = 'Subdomain Not Allowed';
  }

  export class DomainExists implements Cumulonimbus.Structures.Error {
    public readonly code = 'DOMAIN_EXISTS_ERROR';
    public readonly message: string = 'Domain Exists';
  }

  export class UserExists implements Cumulonimbus.Structures.Error {
    public readonly code = 'USER_EXISTS_ERROR';
    public readonly message: string = 'User Exists';
  }

  export class InstructionExists implements Cumulonimbus.Structures.Error {
    public readonly code = 'INSTRUCTION_EXISTS_ERROR';
    public readonly message: string = 'Instruction Exists';
  }

  export class MissingFields implements Cumulonimbus.Structures.Error {
    public readonly code = 'MISSING_FIELDS_ERROR';
    public readonly message: string = 'Missing Fields';
    constructor(public readonly fields: string[]) {}
  }

  export class Banned implements Cumulonimbus.Structures.Error {
    public readonly code = 'BANNED_ERROR';
    public readonly message: string = 'Banned';
  }

  export class BodyTooLarge implements Cumulonimbus.Structures.Error {
    public readonly code = 'BODY_TOO_LARGE_ERROR';
    public readonly message: string = 'Body Too Large';
  }

  export class ServiceUnavailable implements Cumulonimbus.Structures.Error {
    public readonly code = 'SERVICE_UNAVAILABLE_ERROR';
    public readonly message: string = 'Service Unavailable';
    constructor(public readonly feature: number) {}
  }

  export class RateLimited implements Cumulonimbus.Structures.Error {
    public readonly code = 'RATELIMITED_ERROR';
    public readonly message: string =
      'You Have Been Ratelimited. Please Try Again Later.';
  }

  export class Internal implements Cumulonimbus.Structures.Error {
    public readonly code = 'INTERNAL_SERVER_ERROR';
    public readonly message: string = 'Internal Server Error';
  }

  export class NotImplemented implements Cumulonimbus.Structures.Error {
    public readonly code = 'NOT_IMPLEMENTED_ERROR';
    public readonly message: string = 'Not Implemented';
  }
}

export namespace Success {
  export class DeleteUser implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_USER_SUCCESS';
    public readonly message: string = 'User Successfully Deleted';
  }

  export class DeleteUsers implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_USERS_SUCCESS';
    public readonly message: string = 'Users Successfully Deleted';
    constructor(public readonly count: number) {}
  }

  export class DeleteFile implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_FILE_SUCCESS';
    public readonly message: string = 'File Successfully Deleted';
  }

  export class DeleteFiles implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_FILES_SUCCESS';
    public readonly message: string = 'Files Successfully Deleted';
    constructor(public readonly count: number) {}
  }

  export class DeleteSession implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_SESSION_SUCCESS';
    public readonly message: string = 'Session Successfully Deleted';
  }

  export class DeleteSessions implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_SESSIONS_SUCCESS';
    public readonly message: string = 'Sessions Successfully Deleted';
    constructor(public readonly count: number) {}
  }

  export class DeleteDomain implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_DOMAIN_SUCCESS';
    public readonly message: string = 'Domain Successfully Deleted';
  }

  export class DeleteDomains implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_DOMAINS_SUCCESS';
    public readonly message: string = 'Domains Successfully Deleted';
    constructor(public readonly count: number) {}
  }

  export class DeleteInstruction implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_INSTRUCTION_SUCCESS';
    public readonly message: string = 'Instruction Successfully Deleted';
  }

  export class DeleteInstructions implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_INSTRUCTIONS_SUCCESS';
    public readonly message: string = 'Instructions Successfully Deleted';
    constructor(public readonly count: number) {}
  }

  export class SendVerificationEmail
    implements Cumulonimbus.Structures.Success
  {
    public readonly code = 'SEND_VERIFICATION_EMAIL_SUCCESS';
    public readonly message: string = 'Verification Email Successfully Sent';
  }

  export class SendPasswordReset implements Cumulonimbus.Structures.Success {
    public readonly code = 'SEND_PASSWORD_RESET_SUCCESS';
    public readonly message: string =
      'Password Reset Request Successfully Sent';
  }

  export class PasswordReset implements Cumulonimbus.Structures.Success {
    public readonly code = 'PASSWORD_RESET_SUCCESS';
    public readonly message: string = 'Password Successfully Reset';
  }

  export class VerifyEmail implements Cumulonimbus.Structures.Success {
    public readonly code = 'VERIFY_EMAIL_SUCCESS';
    public readonly message: string = 'Successfully Verified Email';
  }

  export class DeleteSecondFactor implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_SECOND_FACTOR_SUCCESS';
    public readonly message: string = 'Second Factor Successfully Deleted';
  }

  export class DeleteSecondFactors implements Cumulonimbus.Structures.Success {
    public readonly code = 'DELETE_SECOND_FACTORS_SUCCESS';
    public readonly message: string = 'Second Factors Successfully Deleted';
    constructor(public readonly count: number) {}
  }
}
