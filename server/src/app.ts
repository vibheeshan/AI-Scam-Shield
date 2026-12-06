import express from 'express';
import apiRoutes from './routes/apiRoutes.ts';
import { errorHandler } from './middleware/errorHandler.ts';
import { createSecurityHeadersMiddleware } from './middleware/securityHeaders.ts';

export interface CreateAppOptions {
  isProd?: boolean;
}

export function createApp(options: CreateAppOptions = {}): express.Express {
  const isProd = options.isProd ?? process.env.NODE_ENV === 'production';
  const app = express();

  app.set('trust proxy', 1);
  app.use(createSecurityHeadersMiddleware(isProd));
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false, limit: '1mb' }));

  app.use('/api', apiRoutes);
  app.use(errorHandler);

  return app;
}
