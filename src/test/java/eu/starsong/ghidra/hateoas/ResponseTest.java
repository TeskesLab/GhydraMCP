package eu.starsong.ghidra.hateoas;

import org.junit.Test;

import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

/**
 * Pins the pagination-link construction.
 *
 * <p>A base path that already carries a query string used to get a second "?", which made
 * offset unreachable (every "next" link re-served page 1) and corrupted the other
 * parameters. These tests fail on that behaviour.
 */
public class ResponseTest {

    @SuppressWarnings("unchecked")
    private static String href(Map<String, Object> response, String rel) {
        Map<String, Object> links = (Map<String, Object>) response.get("_links");
        Map<String, Object> link = (Map<String, Object>) links.get(rel);
        return (String) link.get("href");
    }

    @Test
    public void nextLinkKeepsAnExistingQueryString() {
        Map<String, Object> response = Response.ok()
            .pagination(0, 100, 250, 100, "/project/files?folder=%2F&recursive=true")
            .build();

        assertEquals("/project/files?folder=%2F&recursive=true&offset=100&limit=100",
            href(response, "next"));
        assertEquals("/project/files?folder=%2F&recursive=true&offset=0&limit=100",
            href(response, "self"));
    }

    @Test
    public void plainPathStillUsesQuestionMark() {
        Map<String, Object> response = Response.ok()
            .pagination(100, 100, 250, 100, "/functions")
            .build();

        assertEquals("/functions?offset=200&limit=100", href(response, "next"));
        assertEquals("/functions?offset=0&limit=100", href(response, "prev"));
    }

    @Test
    public void theOldFormulaFailsTheAssertion() {
        // The negative control: the formula this fix replaced put a second "?" into the
        // path, so "offset" was never parsed and "recursive" became "true?offset=100".
        String basePath = "/project/files?folder=%2F&recursive=true";
        String oldNext = basePath + "?offset=" + 100 + "&limit=" + 100;
        String expected = "/project/files?folder=%2F&recursive=true&offset=100&limit=100";

        assertNotEquals("the old formula must not produce the expected href",
            expected, oldNext);

        Map<String, Object> response = Response.ok()
            .pagination(0, 100, 250, 100, basePath)
            .build();
        assertEquals(expected, href(response, "next"));
    }

    @Test
    public void paginationMetadataIsNestedUnderMeta() {
        Map<String, Object> response = Response.ok()
            .pagination(0, 100, 250, 100, "/functions")
            .build();

        @SuppressWarnings("unchecked")
        Map<String, Object> meta = (Map<String, Object>) response.get("meta");
        assertEquals(250, meta.get("total"));
        assertEquals(0, meta.get("offset"));
        assertEquals(100, meta.get("limit"));
    }

    @Test
    public void filtersAreEncodedAndKept() {
        assertEquals("/classes?name=My%3A%3AClass",
            Paginator.withFilters("/classes", "name", "My::Class"));
        assertEquals("/datatypes?category=%2Fnet&kind=struct",
            Paginator.withFilters("/datatypes", "category", "/net", "kind", "struct"));
        assertEquals("/project/files?folder=%2F&name=x",
            Paginator.withFilters("/project/files?folder=%2F", "name", "x"));
    }

    @Test
    public void emptyFiltersAreDropped() {
        assertEquals("/structs", Paginator.withFilters("/structs", "category", null, "name", ""));
        assertEquals("/structs", Paginator.withFilters("/structs"));
    }

    @Test
    public void pageWithRealTotalEmitsNextLink() {
        // The caller collected offset+limit+1 items and knows the real total: the next link
        // must exist, which is exactly what the old budget-based total suppressed.
        List<String> items = List.of("a", "b", "c");
        var result = Paginator.paginateWithTotal(items, 250, 0, 2, "/xrefs");

        assertEquals(250, result.total());
        assertEquals(2, result.items().size());
        assertTrue(result.hasNext());
    }

    @Test
    public void pageWithRealTotalStopsAtTheEnd() {
        List<String> items = List.of("a", "b");
        var result = Paginator.paginateWithTotal(items, 2, 0, 2, "/xrefs");

        assertEquals(2, result.total());
        assertFalse(result.hasNext());
    }

    @Test
    public void pageWithRealTotalNeverReportsFewerThanThePage() {
        // A caller that passes a total smaller than the page it collected must not produce a
        // response that claims fewer items than it just returned.
        List<String> items = List.of("a", "b", "c");
        var result = Paginator.paginateWithTotal(items, 1, 0, 3, "/xrefs");

        assertEquals(3, result.total());
    }

    @Test
    public void theSecondPageIsCutFromTheCollectedList() {
        // The collected list covers the requested page plus one probe item; the page is
        // the window [offset, offset+limit) of it.
        List<String> items = List.of("a", "b", "c", "d");
        var result = Paginator.paginateWithTotal(items, 4, 2, 2, "/xrefs");

        assertEquals(List.of("c", "d"), result.items());
        assertEquals(2, result.offset());
    }

    @Test
    public void anUncountedPageAlsoKeepsAnExistingQueryString() {
        // The uncounted branch builds its own links; it had the same second-"?" defect.
        var result = new eu.starsong.ghidra.hateoas.PaginatedResult<>(
            List.of("a", "b"), 0, 0, 2, "/xrefs?to_addr=0x401000", false);

        Map<String, Object> links = result.links();
        @SuppressWarnings("unchecked")
        Map<String, Object> next = (Map<String, Object>) links.get("next");
        assertEquals("/xrefs?to_addr=0x401000&offset=2&limit=2", next.get("href"));
    }
}
