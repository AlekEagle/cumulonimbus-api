import SecondFactor from '../DB/SecondFactor.js';
import { Errors } from '../utils/TemplateResponses.js';
import logger from '../utils/LogMachine.js';
import {
  generateSecondFactorChallenge,
  verifySecondFactor,
} from '../utils/SecondFactor.js';
import { MAX_PASSWORD_LENGTH_BYTES } from '../utils/Constants.js';

import { RequestHandler } from 'express';
import Bcrypt from 'bcrypt';

// A middleware that will reverify the user's identity using their password or second factors.
// This can be used in place of SessionChecker.
// This MUST be used in an endpoint that does not use the GET method, as it requires a body.
export default function ReverifyIdentity(
  staffRequired: boolean = false,
): RequestHandler {
  return async (req, res, next) => {
    if (!req.user) {
      logger.warn(
        `A request to a route that requires a session was made without a session. Route: ${req.path}`,
      );
      return res.status(401).json(new Errors.InvalidSession());
    } else {
      if (staffRequired && !req.user.staff) {
        logger.warn(
          `A request to a route that requires staff privileges was made without staff privileges. Route: ${req.path} | User: ${req.user.username} (${req.user.id})`,
        );
        return res.status(403).json(new Errors.InsufficientPermissions());
      } else
        logger.debug(
          `Route: ${req.path} | staff required: ${staffRequired} | User: ${req.user.username} (${req.user.id})`,
        );
    }

    const secondFactors = await SecondFactor.findAll({
        where: {
          user: req.user.id,
        },
      }),
      availableFactors = secondFactors
        .map((factor) => factor.type)
        .filter((t, i, a) => a.indexOf(t) === i);

    if (availableFactors.length === 0 && staffRequired) {
      logger.warn(
        `User ${req.user.username} (${req.user.id}) attempted to access a staff-only endpoint without any second factors. Route: ${req.path}`,
      );
      return res.status(401).json(new Errors.EndpointRequiresSecondFactor());
    }

    // If the session the user is using is a scoped session, we will skip the reverify process.
    if (req.session!.permissionFlags !== null) return next();

    // Check if the user provided a body. If they didn't, we will send an error response.
    if (!req.body)
      return res.status(400).json(new Errors.MissingFields(['password']));

    // Are we responding to a second factor challenge?
    if (req.body['2fa'] && req.body['2fa'].token) {
      // Yes we are, let's make sure the user actually has a second factor to verify against.
      if (availableFactors.length === 0) {
        // They don't have any second factors to verify against.
        logger.warn(
          `User ${req.user.username} (${req.user.id}) attempted to respond to a second factor challenge without having any second factors. Route: ${req.path}`,
        );
        return res.status(400).json(new Errors.UserRequiresSecondFactor());
      } else {
        // They have second factors, so we will attempt to verify them.
        try {
          if (await verifySecondFactor(req.body['2fa'], req.user, res)) {
            logger.debug(
              `User ${req.user.username} (${req.user.id}) successfully reverified their identity using their second factor.`,
            );
            return next();
          } else {
            // verifySecondFactor deals with sending the error response. We're done here.
            return;
          }
        } catch (e) {
          logger.error(e);
          return res.status(500).json(new Errors.Internal());
        }
      }
    } else {
      // They are not responding to a second factor challenge. Do they have their password to reverify their identity?
      if (!req.body.password || req.body.password.length === 0)
        return res.status(400).json(new Errors.MissingFields(['password']));
      // Is the password longer than the maximum allowed length.
      else if (
        Buffer.byteLength(req.body.password, 'utf-8') >
        MAX_PASSWORD_LENGTH_BYTES
      )
        return res.status(400).json(new Errors.BodyTooLarge());
      // Do the passwords match?
      else if (!(await Bcrypt.compare(req.body.password, req.user.password)))
        return res.status(401).json(new Errors.InvalidPassword());
      else {
        // Does the user have any second factors to verify against?
        if (availableFactors.length === 0) {
          // They don't have any second factors to verify against.
          return next();
        } else {
          // They have second factors, so we will issue a challenge.
          return res
            .status(401)
            .json(await generateSecondFactorChallenge(req.user));
        }
      }
    }
  };
}
