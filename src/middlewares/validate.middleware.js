export function validate(schemas) {
  return (req, res, next) => {
    try {
      const validated = {};
      for (const source of ['params', 'query', 'body']) {
        if (schemas[source]) {
          validated[source] = schemas[source].parse(req[source] ?? {});
        }
      }
      req.validated = validated;
      next();
    } catch (error) {
      next(error);
    }
  };
}
