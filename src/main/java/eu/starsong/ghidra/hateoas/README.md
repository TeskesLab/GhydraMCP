# HATEOAS Envelope & Pagination (`eu.starsong.ghidra.hateoas`)

## Overview
Standardized JSON response envelope, HATEOAS link builders, and pagination helpers.

## Interface
- final class LinkFormat (package-private): static format(String, Object...) [LinkFormat.java:LinkFormat,format]
- public class Links: builder(), self(String, Object...), link(String, String, Object...), linkWithMethod(String, String, String, Object...), linkIf(boolean, String, String, Object...), build(), static href(String, Object...) [Links.java:Links]
- public class PaginatedResult<T>: constructors (5-arg, 6-arg with counted), items(), total(), offset(), limit(), hasNext(), hasPrev(), withItemLinks(Function<T, Map<String, Object>>), toResponse(), toResponse(Context, int), metadata(), links() [PaginatedResult.java:PaginatedResult]
- public class Paginator: static paginate(...) (3 overloads), paginateAndMap(List<T>, Pagination, String, Function<T, R>), paginateWithTotal(...) (2 overloads), withQueryParams(String, String), withFilters(String, String...) [Paginator.java:Paginator]
- public class Response: static ok(), ok(Object), ok(Context, int, Object), error(String, String), error(Context, int, String, String); instance self(String, Object...), link(String, String, Object...), linkWithMethod(String, String, String, Object...), meta(String, Object), pagination(int, int, int, String), build(); package-private pagination(int, int, int, int, String), static withPageParams(String, int, int) [Response.java:Response]

## Invariants
<details>
<summary>Expand invariants (8 items)</summary>

- LinkFormat.format returns template unchanged when args is null/empty; substitutes {} and {name} placeholders left-to-right and leaves unmatched placeholders literal [LinkFormat.java:format]
- Links.build returns a defensive LinkedHashMap copy preserving insertion order; linkWithMethod is kept separate from link so single-arg template calls cannot resolve to the method parameter [Links.java:build,linkWithMethod]
- PaginatedResult distinguishes counted vs uncounted mode: when counted is false, metadata omits total and sets counted=false, while hasNext and next link check items.size() >= limit; when counted is true, next checks offset + items.size() < total [PaginatedResult.java:hasNext,toResponse,metadata]
- PaginatedResult.wrapWithLinks flattens _links onto top-level Map copies or Gson JsonObjects (using serializeNulls, disableHtmlEscaping, LONG_OR_DOUBLE) and returns items untouched if links are null/empty or serialization does not yield a JsonObject [PaginatedResult.java:wrapWithLinks,GSON]
- Paginator.paginate clamps start to [0, total] and end to min(total, start + limit), returning an empty list with total=0 on null/empty input; paginateWithTotal uses Math.max(total, from + page.size()) [Paginator.java:paginate,paginateWithTotal]
- Paginator.withFilters skips null/empty keys or values and URL-encodes values in UTF-8; Paginator.withQueryParams and Response.withPageParams choose '&' vs '?' based on whether basePath already contains '?' [Paginator.java:withFilters,withQueryParams;Response.java:withPageParams]
- Response.build promotes meta keys 'id', 'instance', and 'timestamp' to top-level response fields, nests remaining meta keys under 'meta' (omitted when empty), and omits '_links' when empty [Response.java:build]
- Response.addMeta uses header X-Request-ID or falls back to a random UUID, sets instance to http://localhost:<port>, and sets timestamp to System.currentTimeMillis() [Response.java:addMeta]

</details>

## Side Effects
- None

## Verification
- Run: `mvn test`
