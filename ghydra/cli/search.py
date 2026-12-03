"""Unified search commands."""

import click

from ..client.exceptions import GhidraError
from ..utils import should_page, page_output, rich_echo

# The kinds the server knows about. An unknown kind is a 400, so the choice is
# checked here first: a typo must not cost a round trip.
SEARCH_KINDS = ['functions', 'symbols', 'strings', 'comments', 'bytes']


@click.group('search')
def search():
    """Search the program for a term.

    One query across functions, symbols, strings, comments and bytes.

    \b
    Examples:
        ghydra search query "malloc"
        ghydra search query "http" --kind strings
    """
    pass


@search.command('query')
@click.argument('query')
@click.option('--kind', 'kinds', multiple=True,
              type=click.Choice(SEARCH_KINDS, case_sensitive=False),
              help='Only search this kind; repeat it to search more than one')
@click.option('--limit', type=int, default=100,
              help='Maximum hits to return (default: 100)')
@click.pass_context
def search_query(ctx, query, kinds, limit):
    """Search the program for QUERY.

    Without --kind every kind is searched. The hits come back ordered by
    score, and the answer says how many of them each kind contributed.

    \b
    Examples:
        ghydra search query "malloc"
        ghydra search query "http" --kind strings
        ghydra search query "flag" --kind functions --kind symbols --limit 20
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {
            'q': query,
            'limit': limit
        }

        if kinds:
            params['kinds'] = ','.join(kinds)

        response = client.get('search', params=params)
        output = formatter.format_search_results(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)
