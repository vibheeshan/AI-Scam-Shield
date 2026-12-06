import helmet, { type HelmetOptions } from 'helmet';

export function buildHelmetOptions(isProd: boolean): HelmetOptions {
  const scriptSrc = isProd
    ? ["'self'", 'https://apis.google.com', 'https://www.gstatic.com']
    : ["'self'", "'unsafe-inline'", 'https://apis.google.com', 'https://www.gstatic.com'];

  const connectSrc = [
    "'self'",
    'https://*.googleapis.com',
    'https://*.firebaseio.com',
    'https://accounts.google.com',
    'https://apis.google.com',
    'https://*.firebaseapp.com',
    'wss://*.firebaseio.com',
    ...(isProd ? [] : ['ws:', 'wss:']),
  ];

  return {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        baseUri: ["'self'"],
        objectSrc: ["'none'"],
        formAction: ["'self'"],
        scriptSrc,
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:', 'blob:', 'https://*.googleusercontent.com'],
        connectSrc,
        frameSrc: ["'self'", 'https://accounts.google.com', 'https://*.firebaseapp.com'],
        frameAncestors: [
          "'self'",
          'https://aistudio.google.com',
          'https://*.aistudio.google.com',
          'https://*.usercontent.goog',
        ],
        upgradeInsecureRequests: isProd ? [] : null,
      },
    },
    frameguard: false,
    crossOriginEmbedderPolicy: false,
    crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    xContentTypeOptions: true,
  };
}

export function createSecurityHeadersMiddleware(isProd: boolean) {
  return helmet(buildHelmetOptions(isProd));
}
