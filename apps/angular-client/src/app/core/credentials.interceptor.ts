import type { HttpInterceptorFn } from '@angular/common/http';

/**
 * Ensures all BFF/Gateway calls include HttpOnly session cookies without ever
 * touching Authorization headers or Web Storage in browser JS.
 */
export const bffCredentialsInterceptor: HttpInterceptorFn = (req, next) => {
  return next(req.clone({ withCredentials: true }));
};
