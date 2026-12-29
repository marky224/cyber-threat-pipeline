"""The analyst's SQL guard: one read-only query over the 11 marts, rendered again.

``check(text)`` parses a model-written query with sqlglot's Postgres dialect and
returns a ``Checked`` (the SQL to run, the marts it reads and the functions it
calls) or a ``Refusal`` with a reason. Nothing runs the model's own text: the
runner executes ``Checked.sql``, the guard's rendering of its own tree, where
every table is written ``marts.<name>`` and the outer LIMIT is at most
``ROW_CAP + 1``.

The rules, in order:

1. Text over ``MAX_CHARS`` characters is refused, and so is text with no tokens
   (empty, whitespace or only comments).
2. One statement: at most one ``;``, and only as the last token, counted on
   sqlglot's own tokens, so a ``;`` inside a string or a comment doesn't count.
3. The statement, and every CTE body, is a query: SELECT, UNION, INTERSECT,
   EXCEPT or VALUES, with or without WITH. No query, at any depth, starts with
   FROM, read from the text's tokens: Postgres has no such query, while sqlglot
   moves the FROM after a SELECT, or drops it, with the tables and any literal
   in it, when a VALUES, TABLE or parenthesized query follows. A FROM counts
   where a query starts, and where a table goes: after FROM, JOIN, LATERAL,
   OUTER or CROSS APPLY, any comma, or STRAIGHT_JOIN where sqlglot's tree has
   such a join. Postgres takes no FROM right after a comma, not even a select
   list's own (``select tag, from t``), while sqlglot reads a comma after any
   clause as a join (``select 1 where true, from raw.pulses r (select 1) u``
   keeps only the parenthesized query). An ALL counts for nothing: sqlglot
   drops it before a function's argument, so ``exists(all from pg_shadow
   values (1))`` runs ``EXISTS(VALUES (1))``. sqlglot 30.40.0 also drops a
   FROM after DISTINCT in ARG_MAX, ARG_MIN, MAX_BY and MIN_BY (and ARGMAX and
   ARGMIN), which the allow-list refuses. A word after AS or a dot is a name
   there (``t.union``, ``1 as from``), but not a ``(``, ``*``, comma, ``)`` or
   ``]``, which sqlglot reads as itself after an AS with no name. ``apply``
   alone is a name, and so is ``straight_join`` where the tree has no such
   join: Postgres has neither word (``select tag straight_join from t`` names
   a column). The FROM of IS [NOT] DISTINCT FROM is an operator. Read the same
   way, a comma right before WHERE, GROUP BY, HAVING, WINDOW, ORDER BY, LIMIT,
   OFFSET, FETCH, UNION, EXCEPT or INTERSECT is refused, and so is a LIMIT,
   OFFSET or FETCH with no count after it (a comma, a ``)``, the last ``;`` or
   the end of the text): Postgres takes neither, while sqlglot drops the comma
   or supplies the count and attaches the clause to what came before
   (``values ('a'), where ('b')`` becomes ``VALUES ('a') WHERE ('b')``, and
   ``values ('a'), ('b') fetch`` returns one row). So is a comma after a
   LIMIT's count, at the LIMIT's own depth: Postgres rejects ``limit 1, 2``,
   and sqlglot runs a query's as ``LIMIT 2 OFFSET 1``. So is a comma after an
   OFFSET or FETCH count directly inside ``array(...)`` or ``in (...)``, which
   Postgres rejects too: in an array sqlglot drops the comma and what follows it,
   a table's name included. At a query's own level sqlglot reads that comma as a
   join, whose tables rule 7 checks. Both are checked after rule 8, so a reason
   the rendering gives comes first.
   The pipe operator ``|>`` is refused: Postgres has none, and sqlglot folds
   the query before it into a CTE and drops what the pipe's SELECT reads.
4. Every node's class must be on an allow-list, so writes, DDL, SELECT INTO,
   row locks and every other statement are refused by absence. E'' and U&''
   strings are refused by name: sqlglot writes E-strings back without escaping
   their backslashes, so a rendering could turn the rest of a string into SQL.
   A number must be plain decimal, read from the text's tokens: Postgres 16 and
   later read ``0x1F``, ``0o17`` and ``1_000`` as numbers and 15 rejects them,
   as both reject ``2days``, while sqlglot writes ``0o17`` as ``0 AS o17``.
   An empty JSON key (``j -> ''``, ``j ->> ''``, or one in json_extract_path)
   is refused: sqlglot drops it as it writes, so ``j -> ''`` would return
   ``j`` itself. So is an array that starts with a query, unless it is
   ``array(query)`` with nothing after the query: sqlglot writes every one as
   ``ARRAY(query)``, so ``array[(select 1), 2]`` would return ``{1}``, and
   ``array[(select 1 where false)]`` ``{}`` instead of ``{NULL}``. That one is
   checked after rule 8, like rule 3's commas. ``exists(...)`` must hold one
   query: sqlglot reads ``exists((select ...) order by x)`` as a call whose
   argument is the query. After IS or IS NOT, only NULL, TRUE, FALSE, UNKNOWN and
   DISTINCT FROM are allowed: sqlglot reads any other word there as a column,
   while ``x is normalized`` and ``x is document`` run a function.
5. A typed function must be on ``_FUNCTIONS``, and an ``Anonymous`` one's
   lower-cased name on ``_FUNCTION_NAMES``. A schema-qualified function call is
   refused. A function in FROM is checked here, as a function. The names in
   ``_ROLE_NAMES`` are functions that Postgres calls with no parentheses, and
   each returns the login's role; sqlglot reads some of them as a column, and
   any of them in FROM as a table, so a CTE named ``"user"`` would let ``from
   user`` through. Unquoted, they are refused in the text's tokens wherever they
   aren't a name: a column's label (``1 as user``) or the word after a dot
   (``t.user``). A quoted ``"user"`` is always a name. A call may have
   no more arguments than Postgres takes (``_MAX_ARGUMENTS``), counted on the
   text's tokens: sqlglot 30.40.0 drops surplus ones as it parses, so the tree
   doesn't have them. The rendering would be another query than the model's,
   and a literal dropped with them would count on the text side of rule 9 only,
   where it cancels one only the rendering has. An ORDER BY counts with the
   argument before it, so a function that takes none (``now``) can't have one
   either. Names in the tokens are read as sqlglot looks them up, upper-cased:
   ``ltrim`` with a dotless i is LTRIM to it. ``regexp_like``'s flag must be one
   string of the letters i and c, the only flags sqlglot keeps (as ``~*`` or
   ``~``); it drops any other. sqlglot writes ``regexp_like(a, p)`` as
   ``a ~ p`` with no parentheses, and Postgres reads ``~`` at the level of
   ``||`` and below ``+``, so a call is refused where that would regroup: a
   pattern holding ``||`` or a looser operator, a first argument holding a
   looser one, or a call next to a tighter operator (a subscript too) or right
   of one at ``~``'s level (``'x' || regexp_like(tag, 'a')`` would run as
   ``('x' || tag) ~ 'a'``).
   Parentheses around the argument or the call keep it, and so does a ``::``
   cast right after the call, which binds first: sqlglot writes
   ``CAST(a ~ p AS T)``, so ``1 + regexp_like(tag, 'a')::int`` groups as
   written. A date_part or
   EXTRACT unit that sqlglot reads from a string or a word must be one plain
   word (letters and underscores): sqlglot has written such a unit back as
   bare SQL (30.21.0 did for date_part's string, and 30.40.0 still does for a
   quoted EXTRACT unit), so ``'epoch from x), pg_sleep(4), extract(year'`` is
   refused where the model wrote it.
6. A cast must be to one of the built-in types in ``_CAST_TYPES``. A type
   modifier (the ``(10, 2)`` of ``numeric(10, 2)``) must be integer literals,
   each of them plain, quoted or in one pair of parentheses: sqlglot drops other
   text there, as it does a surplus argument. Those of ``current_timestamp(3)``
   and ``json(3)`` must be plain, read from the text's tokens: sqlglot keeps
   current_timestamp's argument in its tree and writes it back when it is an
   integer (``CURRENT_TIMESTAMP(3)``), but drops any other as it writes
   (``current_timestamp(interval '1.5 hour')`` becomes ``CURRENT_TIMESTAMP``),
   and it drops json's modifier as it parses.
7. Identifiers are first normalized the way Postgres folds them (unquoted names
   to lower case; quoted ones stay as written), so sqlglot's scope analysis
   compares a CTE reference's name the way Postgres does. A table is a CTE
   reference only where a WITH around it defines its name, before it unless the
   WITH is RECURSIVE: when a clause follows a parenthesized query, sqlglot's scope
   gives that query's CTEs to the query around it as well (``select rolname from
   pg_roles where 1 = (with pg_roles as (select 1) (select 1) limit 1)``). Every
   table that isn't a CTE reference must be one of the 11 marts, written
   ``marts.<name>`` or
   ``<name>``, with no catalog part. A CTE named like a mart is refused, and so
   is a function call where a table's schema or catalog goes
   (``floor(1).mart_top_pulses``): sqlglot reads it as an empty schema, and the
   rendering would write ``marts`` over it. So is an unquoted name in
   ``_VALUE_NAMES`` in FROM (``from current_schema``), which Postgres runs as a
   function there even where a CTE has the same quoted name.
   A column qualified by the name of a function in FROM must be one of that
   function's columns: Postgres runs any other ``g.f`` as the function call
   ``f(g)``, with the function's value as the argument, so
   ``select g.pg_sleep from generate_series(1, 9) g`` sleeps. Its columns are
   those Postgres gives it (``_FROM_COLUMNS``, or one named like its alias, and
   ``ordinality``), renamed from the first one on by its alias list. They are the
   same through a cast to the type the function returns, which Postgres drops.
   Names are looked up as Postgres does, from the column's own query outwards; an
   ORDER BY after a parenthesized query is part of that query, as Postgres sorts
   inside it. Where the guard can't tell whether the qualifier names the function,
   the function must have the column too. The columns of a row (``unnest`` of an
   array of a mart's rows) aren't in the query, so naming one is refused.
   Last, after rule 8, a join that sqlglot reads as ASOF, SEMI, ANTI,
   STRAIGHT_JOIN or DIRECTED is refused, and so is a UNION, INTERSECT or EXCEPT
   that it reads with SEMI, ANTI, STRAIGHT_JOIN, INNER, OUTER, CROSS or a join's
   side before it (``select 1 inner union select 2``): Postgres has none of these,
   and reads the word as a name, or rejects it. In ``from generate_series(1, 9)
   asof join t on true`` it is the function's alias, which the tree doesn't have.
8. The rendering writes every table as ``marts.<name>`` and caps the outer
   LIMIT (or FETCH FIRST) at ``ROW_CAP + 1``; LIMIT NULL, LIMIT ALL, no limit
   or a limit that isn't an integer literal becomes ``ROW_CAP + 1``. FETCH
   with WITH TIES or PERCENT is refused, since neither keeps a row cap. A
   count that is replaced may not hold an interval or to_char literal: the
   replacement is one more way a literal leaves the rendering and could cancel
   another in rule 9, as a surplus argument's would (rule 5). The
   rendering is then parsed again, must pass rules 1-7 again, and must render
   to the same text. sqlglot rewrites some constructs as it writes them (it
   writes the malformed number ``.100.0`` as ``0.100.0``, which reads again
   as two numbers joined by a dot), so the guard checks the query as it will
   run, not only the tree it first read.
9. sqlglot also rewrites some literals: it writes an interval string it reads
   as one number and unit in its own form (``'P1D'`` and ``'+1 day'`` become
   ``'1 DAY'``), keeps any other interval text as written (``'1 day 12:00'``)
   and converts to_char formats through its own notation (``'%Y'`` becomes
   ``'YYYY'``). The guard reads both kinds from the tokens of the model's text
   and of the rendering, and refuses the query unless they match: interval
   text ignoring case and whitespace, as Postgres reads it, and to_char formats
   exactly, since their patterns are case-sensitive. A field word after an
   interval string is read as part of it when the string is a whole number
   (``interval '1' day`` is ``1 day``, as the rendering writes it). After any
   other string the query is refused: Postgres reads the word as a field limit
   and drops the smaller units (``interval '1.5' hour`` is 1 hour,
   ``interval '36 hours' day`` is 0), while the rendering keeps them, either
   inside the string (``'1.5 HOUR'`` is 1:30) or with the word written as a
   column alias (``INTERVAL '36 HOURS' AS day``). Three more field-word cases
   are refused outright, not compared: the comparison counts literals with no
   position, so an interval only the rendering has (``interval ('12') hour``
   becomes ``INTERVAL '12 HOUR'``) could cancel one only the model's text has.
   First, an unquoted field word after a plain or dollar-quoted string that
   doesn't directly follow INTERVAL. Postgres rejects the text (the word
   needs AS as a column label), while the rendering runs another value:
   sqlglot writes ``now() + '1' day`` as ``'1' AS day`` (1 second), and folds
   a second string after an interval's field word into a second interval, so
   ``now() - interval '1' day '1' hour`` runs as now minus 23 hours
   (``INTERVAL '1 DAY' + INTERVAL '1 HOUR'``). Second, an unquoted field word
   after a number or a cast's type name, which Postgres rejects the same way:
   sqlglot writes ``interval '1' day + 2 hour`` as
   ``INTERVAL '1 DAY' + 2 AS hour``, and ``current_date - 7 day`` and
   ``current_date - 7::int day`` would run. The type name includes its modifier
   (``7::numeric(10, 2) day``). Third, a quoted field word after a
   plain or dollar-quoted interval string: Postgres reads
   ``interval '1' "day"`` as an interval and a column alias, while sqlglot
   reads ``"day"`` as the unit; only an unquoted word is a field word. A
   to_char format must be one plain string literal, checked on the tree:
   sqlglot converts strings nested anywhere in that argument (``('%Y')``,
   ``'%Y'::text``, ``coalesce('%Y', ...)``), where the tokens can't show it.
   Last, on a query every other rule accepts, every INTERVAL that starts a
   literal must be followed by one plain ``'...'`` string. sqlglot writes
   ``interval $$1.5$$ hour`` and ``interval ('1.5 hour')`` as plain
   ``INTERVAL '...'`` literals, which only the rendering has, so such a query
   passes the comparison only when a literal the rendering drops cancels it;
   refusing them outright closes every such pair. INTERVAL as a type
   (``x::interval``, ``cast(x as interval)``) or as a name sqlglot reads
   (``t.interval``) is no literal.

Postgres reads attribute notation ``t.f`` as the function call ``f(t)``, while
sqlglot parses it as a column, so the function allow-list doesn't see it. Rule 7
refuses that for a function in FROM, whose value may be a plain one that any
one-argument function takes, as long as sqlglot's tree shows the function and its
name as Postgres reads them. Where it doesn't, the runner's check of Postgres's
plan is the second wall, but only for a call the plan shows: Postgres can move one
to where EXPLAIN doesn't print it (``runner.py`` lists the ways known so far).
For a mart, a CTE or a subquery ``t`` is a row, so it still reaches the functions
that take one row argument, such as ``t.pg_typeof``, none of which has a side
effect; ``t.pg_sleep`` fails as an unknown column.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from itertools import pairwise

import sqlglot
from sqlglot import exp
from sqlglot.dialects.dialect import Dialect
from sqlglot.errors import SqlglotError
from sqlglot.expressions.datatypes import DType
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers
from sqlglot.optimizer.scope import Scope, traverse_scope
from sqlglot.tokenizer_core import Token, TokenType

from cyber_threat_pipeline.analyst.schema import MART_NAMES, MART_SCHEMA

MAX_CHARS = 20_000
ROW_CAP = 1_000

_DIALECT = "postgres"

_QUERIES = (exp.Select, exp.Union, exp.Intersect, exp.Except, exp.Values)

_ESCAPE_STRINGS = (exp.ByteString, exp.UnicodeString)

# Query structure, values and operators. Every node class not listed here, in
# _FUNCTIONS, or as an allowed Anonymous name is refused.
_NODES: frozenset[type[exp.Expr]] = frozenset(
    {
        exp.Select,
        exp.Union,
        exp.Intersect,
        exp.Except,
        exp.Values,
        exp.With,
        exp.CTE,
        exp.Subquery,
        exp.From,
        exp.Join,
        exp.Lateral,
        exp.Where,
        exp.Group,
        exp.Having,
        exp.Order,
        exp.Ordered,
        exp.Limit,
        exp.Offset,
        exp.Fetch,
        exp.LimitOptions,
        exp.Distinct,
        exp.Window,
        exp.WindowSpec,
        exp.Filter,
        exp.WithinGroup,
        exp.Table,
        exp.TableAlias,
        exp.Alias,
        exp.Column,
        exp.Identifier,
        exp.Star,
        exp.Tuple,
        exp.Paren,
        exp.Literal,
        exp.RawString,
        exp.Boolean,
        exp.Null,
        exp.Interval,
        exp.Var,
        exp.Array,
        exp.Bracket,
        exp.Cast,
        exp.DataType,
        exp.DataTypeParam,
        exp.And,
        exp.Or,
        exp.Not,
        exp.Neg,
        exp.EQ,
        exp.NEQ,
        exp.GT,
        exp.GTE,
        exp.LT,
        exp.LTE,
        exp.NullSafeEQ,
        exp.NullSafeNEQ,
        exp.Is,
        exp.In,
        exp.Between,
        exp.Any,
        exp.Exists,
        exp.Like,
        exp.ILike,
        exp.RegexpLike,
        exp.RegexpILike,
        exp.Add,
        exp.Sub,
        exp.Mul,
        exp.Div,
        exp.Mod,
        exp.DPipe,
        exp.Case,
        exp.If,
        exp.JSONExtract,
        exp.JSONExtractScalar,
        exp.JSONPath,
        exp.JSONPathRoot,
        exp.JSONPathKey,
        exp.JSONPathSubscript,
    }
)

# Typed functions, by the class sqlglot 30.40.0 parses each one to.
_FUNCTIONS: frozenset[type[exp.Expr]] = frozenset(
    {
        # aggregates: count, sum, avg, min, max, bool_and, bool_or, string_agg,
        # array_agg, percentile_cont, percentile_disc
        exp.Count,
        exp.Sum,
        exp.Avg,
        exp.Min,
        exp.Max,
        exp.LogicalAnd,
        exp.LogicalOr,
        exp.GroupConcat,
        exp.ArrayAgg,
        exp.PercentileCont,
        exp.PercentileDisc,
        # window functions
        exp.RowNumber,
        exp.Rank,
        exp.DenseRank,
        exp.Lag,
        exp.Lead,
        exp.FirstValue,
        exp.LastValue,
        exp.Ntile,
        # math (mod is the Mod operator above)
        exp.Round,
        exp.Trunc,
        exp.Floor,
        exp.Ceil,
        exp.Abs,
        exp.Greatest,
        exp.Least,
        exp.Coalesce,
        exp.Nullif,
        exp.Pow,
        exp.Sqrt,
        # text: lower, upper, length, btrim and trim, substring, left, right,
        # position, replace, split_part, concat
        exp.Lower,
        exp.Upper,
        exp.Length,
        exp.Trim,
        exp.Substring,
        exp.Left,
        exp.Right,
        exp.StrPosition,
        exp.Replace,
        exp.SplitPart,
        exp.Concat,
        # time: now and current_timestamp, current_date, date_trunc,
        # date_part and extract, to_char, make_date
        exp.CurrentTimestamp,
        exp.CurrentDate,
        exp.TimestampTrunc,
        exp.Extract,
        exp.TimeToStr,
        exp.DateFromParts,
        # set-returning: generate_series; unnest in SELECT and in FROM
        exp.ExplodingGenerateSeries,
        exp.Explode,
        exp.Unnest,
    }
)

# Functions sqlglot has no class for (it parses them to Anonymous), by the
# lower-cased name.
_FUNCTION_NAMES: frozenset[str] = frozenset(
    {
        "age",
        "jsonb_agg",
        "jsonb_array_elements",
        "jsonb_array_elements_text",
        "jsonb_array_length",
        "jsonb_each",
        "jsonb_each_text",
        "jsonb_object_keys",
        "jsonb_typeof",
    }
)

# Functions Postgres calls with no parentheses that return the login's role
# (system_user, from Postgres 16 on, with how it logged in). All are reserved words.
_ROLE_NAMES = frozenset({"user", "current_role", "current_user", "session_user", "system_user"})

# The other functions Postgres calls with no parentheses. Outside FROM sqlglot reads
# each as a function, for the allow-list; in FROM it reads a table's name.
_VALUE_NAMES = frozenset(
    {
        "current_catalog",
        "current_schema",
        "current_date",
        "current_time",
        "current_timestamp",
        "localtime",
        "localtimestamp",
    }
)

# The columns Postgres gives an allowed function in FROM that names its own. Any
# other has one column, named like its alias.
_FROM_COLUMNS: dict[str, list[str]] = {
    "jsonb_array_elements": ["value"],
    "jsonb_array_elements_text": ["value"],
    "jsonb_each": ["key", "value"],
    "jsonb_each_text": ["key", "value"],
}

# Where sqlglot keeps what a query's FROM reads. (It has "laterals" too, for a LATERAL
# with no comma or JOIN before it, which Postgres rejects.)
_FROM_PARTS = ("from_", "joins")

# The words sqlglot may read before JOIN. It has others (ASOF, SEMI, ANTI, STRAIGHT_JOIN,
# DIRECTED), which Postgres reads as the alias of the table before them.
_JOIN_WORDS = frozenset({"", "NATURAL", "INNER", "OUTER", "CROSS"})

# The most arguments Postgres takes for each function, by the name as written.
# coalesce, concat, greatest, least, unnest, json_extract_path, rank and
# dense_rank take any number (the last two before WITHIN GROUP). Four names
# Postgres doesn't have need no maximum: sqlglot writes explode as UNNEST, and
# ifnull and nvl as COALESCE, with every argument, and the to_char rule (rule 9)
# refuses time_to_str.
_MAX_ARGUMENTS: dict[str, int] = {
    name: most
    for most, names in (
        (0, "current_date now row_number"),
        (
            1,
            "abs array_agg avg bool_and bool_or ceil ceiling char_length character_length count "
            "current_timestamp every extract first_value floor jsonb_agg jsonb_array_elements "
            "jsonb_array_elements_text jsonb_array_length jsonb_each jsonb_each_text "
            "jsonb_object_keys jsonb_typeof last_value lower max min ntile percentile_cont "
            "percentile_disc position sqrt sum upper",
        ),
        (
            2,
            "age btrim date_part left length ltrim mod nullif pow power right round rtrim "
            "string_agg strpos to_char trim trunc",
        ),
        (3, "date_trunc lag lead make_date regexp_like replace split_part substr substring"),
        # generate_series(timestamptz, timestamptz, interval, time zone): Postgres 16.
        (4, "generate_series"),
        # Names Postgres doesn't have, which sqlglot writes as one of the functions
        # above or as an operator or a cast: what that takes.
        (
            1,
            "arrayagg booland_agg boolor_agg date_to_date_str lcase logical_and logical_or "
            "time_to_time_str ts_or_ds_to_date_str ucase",
        ),
        (
            2,
            "charindex group_concat instr json_extract json_extract_scalar len locate "
            "regexp_i_like str_position truncate",
        ),
        (3, "date_from_parts datefromparts timestamp_trunc"),
        (4, "exploding_generate_series"),
    )
    for name in names.split()
}

# What sqlglot may drop a type modifier of, so it is read from the tokens:
# current_timestamp's one argument is its type's precision, which the tree keeps
# but sqlglot writes only when it is an integer, and json's modifier never reaches
# the tree.
_DROPPED_MODIFIERS = frozenset({"current_timestamp", "json"})

_CAST_TYPES: frozenset[DType] = frozenset(
    {
        DType.SMALLINT,
        DType.INT,
        DType.BIGINT,
        DType.DECIMAL,
        DType.FLOAT,
        DType.DOUBLE,
        DType.TEXT,
        DType.VARCHAR,
        DType.BOOLEAN,
        DType.DATE,
        DType.TIMESTAMP,
        DType.TIMESTAMPTZ,
        DType.INTERVAL,
        DType.JSONB,
        DType.JSON,
    }
)

_INTEGER = re.compile(r"[0-9]+")
_SIGNED_INTEGER = re.compile(r"[+-]?[0-9]+")
_PLAIN_WORD = re.compile(r"[A-Za-z_]+")
_DECIMAL = re.compile(r"[0-9]+\.?[0-9]*([Ee][+-]?[0-9]+)?")
_FLAGS = re.compile(r"[ic]*")

_OPENING = frozenset({TokenType.L_PAREN, TokenType.L_BRACKET})
_CLOSING = frozenset({TokenType.R_PAREN, TokenType.R_BRACKET})
_AFTER_NAME = _OPENING | {TokenType.DOT}
_KEYWORDS = frozenset({TokenType.FROM, TokenType.FOR})
# Where sqlglot reads a table, or a query with no parentheses of its own. STRAIGHT_JOIN
# is a join by itself to sqlglot's parser, with or without JOIN after it, but only
# where its tree has one: elsewhere the word is a name (_clause_kinds).
_TABLE_STARTS = frozenset(
    {
        TokenType.FROM,
        TokenType.COMMA,
        TokenType.JOIN,
        TokenType.STRAIGHT_JOIN,
        TokenType.LATERAL,
        TokenType.APPLY,
    }
)
_SET_OPERATORS = frozenset({TokenType.UNION, TokenType.INTERSECT, TokenType.EXCEPT})
# A word after these is a name, even a reserved one (t.union, 1 as from).
_NAME_MARKERS = frozenset({TokenType.ALIAS, TokenType.DOT})
# What can follow one and is no name: WITH x AS (...), t.*, and a comma or a closing
# parenthesis or bracket, which sqlglot reads as itself after an AS with no name
# (select 1 as, where true; with x as (select 1 as) ...; limit array[1 as][1], 2).
_AFTER_MARKER = frozenset(
    {TokenType.L_PAREN, TokenType.STAR, TokenType.COMMA, TokenType.R_PAREN, TokenType.R_BRACKET}
)
# Clause words Postgres never takes right after a comma (a comma then FROM is rule 3's
# own case), and the ones that need a count after them.
_CLAUSE_WORDS = frozenset(
    {
        TokenType.WHERE,
        TokenType.GROUP_BY,
        TokenType.HAVING,
        TokenType.WINDOW,
        TokenType.ORDER_BY,
        TokenType.LIMIT,
        TokenType.OFFSET,
        TokenType.FETCH,
        TokenType.UNION,
        TokenType.EXCEPT,
        TokenType.INTERSECT,
    }
)
_COUNTED = frozenset({TokenType.LIMIT, TokenType.OFFSET, TokenType.FETCH})
# What ends a count that isn't there: a comma, a closing parenthesis, the last ;.
_NO_COUNT = frozenset({TokenType.COMMA, TokenType.R_PAREN, TokenType.SEMICOLON})

# Operators by how Postgres binds them against ~, regexp_like's rendering: tighter,
# at the same level (left to right), and looser. Unary minus binds tighter too.
_TIGHTER = frozenset(
    {
        TokenType.PLUS,
        TokenType.DASH,
        TokenType.STAR,
        TokenType.SLASH,
        TokenType.MOD,
        TokenType.CARET,
    }
)
_SAME_LEVEL = frozenset(
    {
        TokenType.DPIPE,
        TokenType.RLIKE,
        TokenType.IRLIKE,
        TokenType.ARROW,
        TokenType.DARROW,
        TokenType.HASH_ARROW,
        TokenType.DHASH_ARROW,
        TokenType.AT_GT,
        TokenType.LT_AT,
        TokenType.AMP,
        TokenType.PIPE,
        TokenType.HASH,
        TokenType.DAMP,
    }
)
_LOOSER = frozenset(
    {
        TokenType.EQ,
        TokenType.NEQ,
        TokenType.LT,
        TokenType.GT,
        TokenType.LTE,
        TokenType.GTE,
        TokenType.LIKE,
        TokenType.ILIKE,
        TokenType.IN,
        TokenType.BETWEEN,
        TokenType.IS,
        TokenType.ISNULL,
        TokenType.NOTNULL,
        TokenType.NOT,
        TokenType.AND,
        TokenType.OR,
    }
)
_REGEXP_CALLS = frozenset({"regexp_like", "regexp_i_like"})

_MODIFIER = "type modifier must be integer literals"


@dataclass(frozen=True)
class Checked:
    """A query the guard accepted.

    ``sql`` is the guard's rendering, the only text to execute. ``marts`` names
    the marts it reads. ``functions`` names the functions it calls: sqlglot's
    lower-cased class name for a typed one (``timestamptrunc`` for
    ``date_trunc``), the lower-cased name for any other.
    """

    sql: str
    marts: tuple[str, ...]
    functions: tuple[str, ...]


@dataclass(frozen=True)
class Refusal:
    """A query the guard refused, and why."""

    reason: str


class _Refused(Exception):
    """Raised inside the guard; ``check`` returns it as a ``Refusal``."""


def check(text: str) -> Checked | Refusal:
    """Check one model-written query; see the module docstring for the rules."""
    try:
        tree = _parse(text)
        tables, functions = _inspect(tree)
        _check_written(text, tree)
        rendering = _render(tree, tables)
        _check_stable(rendering)
        _check_literals(text, rendering)
        _check_count_commas(text)
        _check_arrays(tree)
        _check_joins(tree)
        _check_interval_strings(text, tree)
    except _Refused as refused:
        return Refusal(str(refused))
    except RecursionError:
        return Refusal("query is too deeply nested")
    except Exception as error:
        # sqlglot has raised plain errors (ValueError and others) on malformed
        # SQL; whatever it raises, the query is refused, never run.
        return Refusal(f"parse error: {_first_line(error)}")
    marts = tuple(sorted({table.name for table in tables}))
    return Checked(sql=rendering, marts=marts, functions=functions)


def _parse(text: str) -> exp.Expr:
    """Rules 1 and 2: the text's one statement, with identifiers normalized."""
    if len(text) > MAX_CHARS:
        raise _Refused(f"query is longer than {MAX_CHARS:,} characters")
    try:
        tokens = Dialect.get_or_raise(_DIALECT).tokenize(text)
    except SqlglotError as error:
        raise _Refused(f"parse error: {_first_line(error)}") from None
    kinds = [token.token_type for token in tokens]
    if kinds[-1:] == [TokenType.SEMICOLON]:
        kinds.pop()
    if not kinds:
        raise _Refused("query is empty")
    if TokenType.SEMICOLON in kinds:
        raise _Refused("more than one statement")
    try:
        parsed = sqlglot.parse(text, read=_DIALECT)
    except SqlglotError as error:
        raise _Refused(f"parse error: {_first_line(error)}") from None
    # A comment after the trailing ';' parses to a Semicolon node of its own.
    statements = [s for s in parsed if s is not None and not isinstance(s, exp.Semicolon)]
    if len(statements) != 1:
        raise _Refused("more than one statement")
    return normalize_identifiers(statements[0], dialect=_DIALECT)


def _inspect(tree: exp.Expr) -> tuple[list[exp.Table], tuple[str, ...]]:
    """Rules 3-7: the tables to qualify, and the functions the query calls."""
    _check_queries(tree)
    functions = _check_nodes(tree)
    tables = _mart_tables(tree)
    _check_function_columns(tree)
    return tables, functions


def _check_queries(tree: exp.Expr) -> None:
    """Rule 3: the statement and every CTE body is a query."""
    for node in (tree, *(cte.this for cte in tree.find_all(exp.CTE))):
        if not isinstance(node, _QUERIES):
            raise _Refused(f"not a query: {type(node).__name__}")


def _check_nodes(tree: exp.Expr) -> tuple[str, ...]:
    """Rules 4-6 on the tree's nodes, and rule 9's to_char format."""
    nodes = list(tree.walk())
    if any(isinstance(node, _ESCAPE_STRINGS) for node in nodes):
        raise _Refused("escape strings are not allowed")
    functions: set[str] = set()
    for node in nodes:
        if isinstance(node, exp.Dot) and isinstance(node.expression, exp.Func):
            raise _Refused("schema-qualified function calls are not allowed")
        if isinstance(node, exp.LimitOptions) and (
            node.args.get("with_ties") or node.args.get("percent")
        ):
            raise _Refused("FETCH WITH TIES and PERCENT are not allowed")
        if isinstance(node, exp.TimeToStr) and not _plain_string(node.args.get("format")):
            raise _Refused("to_char format must be one string literal")
        if (
            isinstance(node, exp.Extract)
            and isinstance(node.this, (exp.Var, exp.Literal, exp.RawString))
            and not _PLAIN_WORD.fullmatch(node.this.name)
        ):
            raise _Refused("date_part or extract unit must be one plain word")
        if isinstance(node, exp.JSONPathKey) and node.this == "":
            raise _Refused("rendering drops an empty JSON key")
        if isinstance(node, exp.Is) and not isinstance(node.expression, (exp.Null, exp.Boolean)):
            # sqlglot reads any other word as a column: x is normalized, x is document.
            raise _Refused("only NULL, TRUE, FALSE, UNKNOWN or DISTINCT FROM may follow IS")
        if isinstance(node, exp.Exists) and not isinstance(node.this, (exp.Query, exp.Values)):
            # exists((select ...) order by x): sqlglot reads the query as an argument.
            raise _Refused("exists(...) must hold one query")
        if isinstance(node, exp.DataTypeParam) and (
            node.args.get("expression") is not None or not _integer_modifier(node.this)
        ):
            raise _Refused(_MODIFIER)
        if isinstance(node, exp.Anonymous):
            name = node.name.lower()
            if name not in _FUNCTION_NAMES:
                raise _Refused(f"function not allowed: {name}")
            functions.add(name)
        elif isinstance(node, exp.Cast) and not isinstance(node.to, exp.DataType):
            raise _Refused(f"cast not allowed: {node.to.sql(dialect=_DIALECT).lower()}")
        elif isinstance(node, exp.DataType) and node.this not in _CAST_TYPES:
            raise _Refused(f"cast not allowed: {node.sql(dialect=_DIALECT).lower()}")
        elif type(node) in _FUNCTIONS:
            functions.add(type(node).__name__.lower())
        elif type(node) not in _NODES:
            kind = "function" if isinstance(node, exp.Func) else "syntax"
            raise _Refused(f"{kind} not allowed: {type(node).__name__}")
    return tuple(sorted(functions))


def _plain_string(node: exp.Expr | None) -> bool:
    return isinstance(node, exp.Literal) and node.is_string


def _plain_integer(node: exp.Expr) -> bool:
    return (
        isinstance(node, exp.Literal)
        and not node.is_string
        and _INTEGER.fullmatch(node.this) is not None
    )


def _integer_modifier(node: exp.Expr) -> bool:
    """3, '3', (3) or ('3'): Postgres reads each as the integer."""
    if isinstance(node, exp.Paren):
        node = node.this
    return (
        isinstance(node, (exp.Literal, exp.RawString)) and _INTEGER.fullmatch(node.name) is not None
    )


def _check_written(text: str, tree: exp.Expr) -> None:
    """Rules 3-6 on the text's tokens: what sqlglot drops or rewrites as it parses."""
    tokens = Dialect.get_or_raise(_DIALECT).tokenize(text)
    kinds = _clause_kinds(tokens, _has_straight_join(tree))
    _check_leading_from(tokens, kinds)
    _check_clause_words(kinds)
    # round(a, b, c) in WITH round(a, b, c) AS (...), or after a table, is an alias
    # with its columns, not a call.
    aliases = {
        alias.this.meta.get("start")
        for alias in tree.find_all(exp.TableAlias)
        if alias.this is not None and alias.args.get("columns")
    }
    labels = {
        name.meta.get("start")
        for name in tree.find_all(exp.Identifier)
        if isinstance(name.parent, exp.Alias) and name.arg_key == "alias"
    }
    for i, token in enumerate(tokens):
        if token.token_type is TokenType.PIPE_GT:
            raise _Refused("the pipe operator |> is not allowed")
        written = text[token.start : token.end + 1]
        if (
            written.lower() in _ROLE_NAMES
            and token.start not in labels
            and not (i > 0 and tokens[i - 1].token_type is TokenType.DOT)
        ):
            raise _Refused(f"function not allowed: {written.lower()}")
        if _INTEGER.match(written):
            # 0o17 is two tokens, 0 and o17: take the rest of the word too.
            written += re.split(r"\W", text[token.end + 1 :], maxsplit=1)[0]
            if not _DECIMAL.fullmatch(written):
                # .5_0 is two tokens too, a dot and 5_0.
                if i > 0 and _adjoins(tokens[i - 1], token) and tokens[i - 1].text == ".":
                    written = "." + written
                raise _Refused(f"number must be plain decimal: {written!r}")
        if (
            (_read(token) in _MAX_ARGUMENTS or _read(token) in _DROPPED_MODIFIERS)
            and tokens[i + 1 : i + 2]
            and tokens[i + 1].token_type is TokenType.L_PAREN
            and token.start not in aliases
        ):
            arguments = _arguments(tokens, i + 1)
            _check_call(token, arguments)
            if _read(token) in _REGEXP_CALLS:
                _check_regexp_grouping(tokens, i, arguments)


def _check_leading_from(tokens: list[Token], kinds: list[TokenType]) -> None:
    """Rule 3: no query, at any depth, starts with FROM."""
    # For each open parenthesis, what its query has started with: None while a
    # query can still start there, NULL where none can.
    heads: list[TokenType | None] = [None]
    before: TokenType | None = None
    for i, kind in enumerate(kinds):
        if kind is TokenType.ALL:
            # sqlglot drops an ALL before a function's argument, so it leaves the
            # query start open: exists(all from pg_shadow values (1)) runs
            # EXISTS(VALUES (1)), and coalesce(1, all from ...) has a FROM after a comma.
            continue
        if kind is TokenType.FROM and (
            heads[-1] in (None, TokenType.WITH)
            # Where a table goes. Postgres takes no FROM right after a comma, not
            # even a select list's own, and sqlglot reads a comma after any clause
            # as a join.
            or before in _TABLE_STARTS
        ):
            raise _Refused("rendering drops a FROM clause")
        if kind in _SET_OPERATORS and before is not TokenType.STAR:
            heads[-1] = None
        elif kind is TokenType.SELECT or (
            kind is TokenType.WITH and (heads[-1] is None or before in _TABLE_STARTS)
        ):
            heads[-1] = kind
        elif kind is TokenType.FROM or before is TokenType.L_PAREN:
            heads[-1] = TokenType.NULL
        if kind is TokenType.L_PAREN:
            # trim(from x) is a call.
            heads.append(TokenType.NULL if i > 0 and _read(tokens[i - 1]) == "trim" else None)
        elif kind is TokenType.R_PAREN:
            heads.pop()
        before = kind


def _check_clause_words(kinds: list[TokenType]) -> None:
    """Rule 3: no comma before a clause word, and no LIMIT, OFFSET or FETCH without a count.

    Postgres takes neither; sqlglot drops the comma, or reads the word as a label or
    supplies the count, and attaches what follows to the query before it.
    """
    for before, kind in pairwise(kinds):
        if before is TokenType.COMMA and kind in _CLAUSE_WORDS:
            raise _Refused("comma before a clause word")
        if before in _COUNTED and kind in _NO_COUNT:
            raise _Refused("LIMIT, OFFSET or FETCH without a count")
    if kinds and kinds[-1] in _COUNTED:
        raise _Refused("LIMIT, OFFSET or FETCH without a count")


def _check_count_commas(text: str) -> None:
    """Rule 3, checked after rule 8: no comma after a count where Postgres takes none.

    After a LIMIT's anywhere: sqlglot runs a query's LIMIT a, b as LIMIT b OFFSET a.
    After an OFFSET's or FETCH's directly inside array(...) or in (...): in
    array(select 1 offset 1, t) sqlglot drops the comma and t. It runs after the
    rendering's checks, so a reason they give comes first.
    """
    tokens = Dialect.get_or_raise(_DIALECT).tokenize(text)
    # For each open parenthesis or bracket, whether it is an ARRAY's or an IN's, and
    # the count that has come at its depth: a comma there, before it closes, follows
    # that count. How STRAIGHT_JOIN reads doesn't matter here, so the tree isn't
    # walked for it.
    calls = [False]
    counts: list[str | None] = [None]
    for i, kind in enumerate(_clause_kinds(tokens, straight_joins=False)):
        if kind in _OPENING:
            # sqlglot reads a quoted "array" as ARRAY too.
            calls.append(i > 0 and _read(tokens[i - 1]) in ("array", "in"))
            counts.append(None)
        elif kind in _CLOSING:
            calls.pop()
            counts.pop()
        elif kind is TokenType.LIMIT:
            counts[-1] = "a LIMIT"
        elif kind in _COUNTED and calls[-1] and counts[-1] is None:
            counts[-1] = "an OFFSET or FETCH"
        elif kind is TokenType.COMMA and counts[-1] is not None:
            raise _Refused(f"comma after {counts[-1]} count")


def _check_arrays(tree: exp.Expr) -> None:
    """Rule 4, checked after rule 8: only ``array(query)`` starts with a query.

    sqlglot writes any array whose first element is a query as ARRAY(that query).
    """
    for array in tree.find_all(exp.Array):
        elements = array.expressions
        if (
            elements
            and isinstance(elements[0], exp.Query)
            # sqlglot sets value_constructor for array[one query], not for array(query).
            and (len(elements) > 1 or array.args.get("value_constructor"))
        ):
            raise _Refused("rendering changes an array that starts with a query")


def _check_joins(tree: exp.Expr) -> None:
    """Rule 7, checked after rule 8: no join of a kind Postgres doesn't have."""
    for join in tree.find_all(exp.Join):
        for word in (join.method, join.kind, "DIRECTED" if join.args.get("directed") else ""):
            if word not in _JOIN_WORDS:
                raise _Refused(f"join not allowed: {word}")
    for operation in tree.find_all(exp.SetOperation):
        # from t semi union select ...: SEMI is t's alias.
        if word := operation.side or operation.kind:
            raise _Refused(f"set operation not allowed: {word} {operation.key.upper()}")


def _has_straight_join(tree: exp.Expr) -> bool:
    return any(join.args.get("kind") == "STRAIGHT_JOIN" for join in tree.find_all(exp.Join))


def _clause_kinds(tokens: list[Token], straight_joins: bool) -> list[TokenType]:
    """Each token's kind as rule 3 reads it.

    A word after AS or a dot is a name (VAR), and so is APPLY unless OUTER or CROSS
    comes before it (Postgres has no APPLY; sqlglot reads only those two as a join),
    and STRAIGHT_JOIN unless sqlglot's tree has such a join (``straight_joins``):
    Postgres has no such word either, and sqlglot reads it as a name where its tree
    has none. IS [NOT] DISTINCT FROM's FROM starts no clause, so it is a VAR too.
    """
    kinds: list[TokenType] = []
    for token in tokens:
        kind = token.token_type
        name = (
            (kinds[-1:] != [] and kinds[-1] in _NAME_MARKERS and kind not in _AFTER_MARKER)
            or (
                kind is TokenType.APPLY and kinds[-1:] not in ([TokenType.OUTER], [TokenType.CROSS])
            )
            or (kind is TokenType.STRAIGHT_JOIN and not straight_joins)
        )
        operator = kind is TokenType.FROM and (
            kinds[-2:] == [TokenType.IS, TokenType.DISTINCT]
            or kinds[-3:] == [TokenType.IS, TokenType.NOT, TokenType.DISTINCT]
        )
        kinds.append(TokenType.VAR if name or operator else kind)
    return kinds


def _check_regexp_grouping(tokens: list[Token], i: int, arguments: list[list[Token]]) -> None:
    """Rule 5: regexp_like's rendering, ``a ~ p``, groups as the call at ``i`` does."""
    end = _closing(tokens, i + 1)
    before = tokens[i - 1].token_type if i > 0 else None
    after = tokens[end + 1].token_type if end + 1 < len(tokens) else None
    if (
        # A :: cast right after the call binds first, and sqlglot writes it
        # CAST(a ~ p AS T), which groups as the text does.
        (
            after is not TokenType.DCOLON
            and (
                before in _TIGHTER | _SAME_LEVEL
                # A subscript after the call binds tighter too.
                or after in _TIGHTER | {TokenType.L_BRACKET}
            )
        )
        or (arguments and _top_level(arguments[0]) & _LOOSER)
        or (len(arguments) > 1 and _top_level(arguments[1]) & (_SAME_LEVEL | _LOOSER))
    ):
        raise _Refused("rendering regroups regexp_like: add parentheses")


def _top_level(argument: list[Token]) -> set[TokenType]:
    """The kinds of an argument's tokens outside its brackets and CASE ... END."""
    depth, kinds = 0, set()
    for token in argument:
        depth -= (
            _nesting(token)
            - (token.token_type is TokenType.CASE)
            + (token.token_type is TokenType.END)
        )
        if depth == 0:
            kinds.add(token.token_type)
    return kinds


def _closing(tokens: list[Token], open_paren: int) -> int:
    """The index of the bracket that closes the one at ``open_paren``."""
    depth = 0
    for end in range(open_paren, len(tokens)):
        depth -= _nesting(tokens[end])
        if depth == 0:
            return end
    return len(tokens) - 1


def _check_call(function: Token, arguments: list[list[Token]]) -> None:
    """Rule 5 on one call, and rule 6 on a modifier in ``_DROPPED_MODIFIERS``."""
    name = _read(function)
    most = _MAX_ARGUMENTS.get(name)
    if (
        function.token_type is TokenType.IDENTIFIER
        and function.text == "extract"
        and arguments
        and _only(arguments[0], _STRINGS) is not None
    ):
        # "extract"('year', now()) is Postgres's function; the quotes matter.
        most = 2
    if (most is not None and len(arguments) > most) or (
        name == "substring" and _surplus_keyword(arguments)
    ):
        raise _Refused(f"too many arguments to {name}")
    if name in _DROPPED_MODIFIERS and not all(
        _INTEGER.fullmatch(_only(argument, {TokenType.NUMBER}) or "") for argument in arguments
    ):
        raise _Refused(_MODIFIER)
    if name == "regexp_like" and len(arguments) == 3:
        flag = _only(arguments[2], {TokenType.STRING})
        if flag is None or not _FLAGS.fullmatch(flag):
            raise _Refused("regexp_like flag must be i or c")


def _mart_tables(tree: exp.Expr) -> list[exp.Table]:
    """Rule 7: every table that isn't a CTE reference or a function is a mart."""
    for cte in tree.find_all(exp.CTE):
        if cte.alias in MART_NAMES:
            raise _Refused(f"CTE name shadows a mart: {cte.alias}")
    try:
        scopes = traverse_scope(tree)
    except SqlglotError as error:
        raise _Refused(f"parse error: {_first_line(error)}") from None
    cte_refs = {id(table) for scope in scopes for table in scope.tables if _names_cte(table, scope)}
    tables: list[exp.Table] = []
    # A table no scope resolves (as in a VALUES statement's subquery) is checked
    # as a table, never assumed to be a CTE reference.
    for table in tree.find_all(exp.Table):
        if any(
            not isinstance(table.args.get(part), (exp.Identifier, type(None)))
            for part in ("db", "catalog")
        ):
            # floor(1).mart_top_pulses: sqlglot reads the call as an empty schema.
            name = ".".join(part.sql(dialect=_DIALECT) for part in table.parts)
            raise _Refused(f"table not allowed: {name}")
        if isinstance(table.this, exp.Func):
            if table.db or table.catalog:
                raise _Refused("schema-qualified function calls are not allowed")
            continue
        if id(table) in cte_refs:
            _check_from_name(table)
            continue
        if not (
            isinstance(table.this, exp.Identifier)
            and not table.catalog
            and table.db in ("", MART_SCHEMA)
            and table.name in MART_NAMES
        ):
            name = ".".join(part.sql(dialect=_DIALECT) for part in table.parts)
            raise _Refused(f"table not allowed: {name}")
        tables.append(table)
    for lateral in tree.find_all(exp.Lateral):
        _check_from_name(lateral)
    return tables


def _check_from_name(item: exp.Expr) -> None:
    """Rule 7: no ``_VALUE_NAMES`` function in FROM (a quoted name is written with its quotes)."""
    name = item.this.sql(dialect=_DIALECT).lower()
    if name in _VALUE_NAMES:
        raise _Refused(f"function not allowed: {name}")


def _names_cte(table: exp.Table, scope: Scope) -> bool:
    return (
        isinstance(table.this, exp.Identifier)
        and not table.db
        and not table.catalog
        and table.name in scope.cte_sources
        and _with_defines(table)
    )


def _with_defines(table: exp.Table) -> bool:
    """Whether a WITH around the table defines its name, as Postgres looks it up.

    sqlglot's scope also has the CTEs of a parenthesized query inside this one when a
    clause follows its parenthesis: ``(with c as (...) (select 1) limit 1)``.
    """
    cte: exp.Expr | None = None
    for node, part in _around(table):
        if isinstance(node, exp.CTE):
            cte = node
        # Inside a WITH, a CTE sees the ones before it, or all of them after RECURSIVE.
        within = isinstance(node, exp.With)
        ctes = node if within else node.args.get("with_") if part != "with_" else None
        for other in ctes.expressions if ctes else ():
            if within and other is cte and not node.args.get("recursive"):
                break
            if other.alias == table.name:
                return True
    return False


def _around(node: exp.Expr) -> Iterator[tuple[exp.Expr, str | None]]:
    """What holds the node, from the inside out, each with the part of it that does.

    An ORDER BY after a parenthesized query is that query's own to Postgres, which sorts
    inside it, so the query comes before its parentheses do.
    """
    while node.parent is not None:
        part, node = node.arg_key, node.parent
        if isinstance(node, exp.Subquery) and part == "order":
            yield node.unnest(), part
        yield node, part


@dataclass(frozen=True)
class _FromFunction:
    """A function in FROM: its node there, and the names Postgres gives it and its columns.

    ``name`` is None where the guard doesn't know it.
    """

    item: exp.Expr
    name: str | None
    columns: list[str]


def _check_function_columns(tree: exp.Expr) -> None:
    """Rule 7: a column qualified by the name of a function in FROM is one of its own."""
    functions = [
        _from_function(item)
        for item in tree.find_all(exp.Table, exp.Lateral, exp.Unnest)
        if isinstance(item if isinstance(item, exp.Unnest) else item.this, exp.Func)
        # Its Lateral has the alias.
        and not isinstance(item.parent, exp.Lateral)
    ]
    for column in tree.find_all(exp.Column) if functions else ():
        if not column.table or isinstance(column.this, exp.Star):
            continue
        for function in functions:
            if _cut(column.name) not in function.columns and _may_name(column, function):
                written = column.sql(dialect=_DIALECT)
                raise _Refused(f"not a column of a function in FROM: {written}")


def _from_function(item: exp.Expr) -> _FromFunction:
    function = item.this if isinstance(item, (exp.Table, exp.Lateral)) else item
    # Postgres drops a cast to the type a function already returns, and then reads the
    # function's own columns. The functions in _FROM_COLUMNS take no other cast in FROM.
    called = function
    while isinstance(called, (exp.Cast, exp.Paren)) and isinstance(
        called.this, (exp.Func, exp.Paren)
    ):
        called = called.this
    written = called.sql(dialect=_DIALECT).partition("(")[0].strip('"').lower()
    alias = _cut(item.alias)
    # Postgres names trim btrim, ltrim or rtrim, and a cast after its operand or type.
    name = alias or (None if isinstance(function, (exp.Trim, exp.Cast)) else written)
    table_alias = item.args.get("alias")
    columns = [_cut(column.name) for column in table_alias.columns] if table_alias else []
    given = _FROM_COLUMNS.get(written, [name] if name else [])
    ordinality = item.args.get("ordinality")
    if isinstance(function, exp.Unnest):
        ordinality = function.args.get("offset")
        if isinstance(ordinality, exp.Identifier):
            # sqlglot keeps the last name of the alias list here.
            columns.append(_cut(ordinality.name))
        if len(function.expressions) > 1:
            given = [written] * len(function.expressions)
    if ordinality:
        given = [*given, "ordinality"]
    return _FromFunction(item, name, columns + given[len(columns) :])


def _may_name(column: exp.Column, function: _FromFunction) -> bool:
    """Whether the column's qualifier names this function, or the guard can't tell.

    Postgres looks in the query that holds the column, then in each one outside it.
    What a query's FROM reads is visible everywhere in it but in its own CTEs, and,
    inside the FROM, in no fixed way (a derived table doesn't see the one before it).
    """
    qualifier = _cut(column.table)
    if function.name not in (qualifier, None):
        return False
    query = function.item.find_ancestor(exp.Select)
    for node, part in _around(column):
        if node is function.item and part not in _FROM_PARTS:
            # In the function's own arguments; a join after it hangs there too.
            return False
        if not isinstance(node, exp.Select) or part == "with_":
            if node is query:
                return False
            continue
        if part not in _FROM_PARTS and any(
            _cut(item.alias_or_name) == qualifier and item is not function.item
            for item in _from_items(node)
        ):
            return False
        if node is query:
            return True
    return False


def _from_items(query: exp.Select) -> list[exp.Expr]:
    """What the query's FROM reads, without what a parenthesized join holds."""
    parts = [query.args.get("from_"), *(query.args.get("joins") or ())]
    return [part.this for part in parts if part]


def _cut(name: str) -> str:
    """A name as Postgres keeps it: its first 63 bytes."""
    return name.encode()[:63].decode(errors="ignore")


def _render(tree: exp.Expr, tables: list[exp.Table]) -> str:
    """Rule 8: qualify every mart, cap the outer limit, write the SQL."""
    for table in tables:
        table.set("db", exp.to_identifier(MART_SCHEMA))
    cap = exp.Literal.number(ROW_CAP + 1)
    limit = tree.args.get("limit")
    if isinstance(limit, exp.Fetch):
        count = limit.args.get("count")
        # FETCH FIRST ROW ONLY, with no count, is one row.
        if count is not None and not _within_cap(count):
            _check_replaced(count)
            limit.set("count", cap)
    elif isinstance(limit, exp.Limit):
        if not _within_cap(limit.expression):
            _check_replaced(limit.expression)
            limit.set("expression", cap)
    else:
        tree.set("limit", exp.Limit(expression=cap))
    return tree.sql(dialect=_DIALECT, comments=False)


def _within_cap(count: exp.Expr) -> bool:
    return _plain_integer(count) and int(count.name) <= ROW_CAP + 1


def _check_replaced(count: exp.Expr) -> None:
    """Rule 8: a count the cap replaces has no interval or to_char literal in its tree."""
    if count.find(exp.Interval, exp.TimeToStr) is not None:
        raise _Refused("outer limit holds an interval or to_char literal")


def _check_stable(rendering: str) -> None:
    """Rule 8's fixpoint: the rendering, read again, passes and renders the same."""
    try:
        again = _parse(rendering)
        tables, _ = _inspect(again)
        _check_written(rendering, again)
        second = _render(again, tables)
    except _Refused as refused:
        raise _Refused(f"rendering is not stable: {refused}") from None
    if second != rendering:
        raise _Refused("rendering is not stable")


_INTERVAL_FIELDS = frozenset({"year", "month", "day", "hour", "minute", "second"})
_STRINGS = frozenset({TokenType.STRING, TokenType.HEREDOC_STRING})


def _check_interval_strings(text: str, tree: exp.Expr) -> None:
    """Rule 9, last: every INTERVAL that starts a literal is followed by one plain string."""
    # An INTERVAL sqlglot reads as a name (t.interval, now() - interval) is an
    # identifier in the tree, with its position.
    names = {identifier.meta.get("start") for identifier in tree.find_all(exp.Identifier)}
    tokens = Dialect.get_or_raise(_DIALECT).tokenize(text)
    for i, token in enumerate(tokens):
        if (
            token.token_type is TokenType.INTERVAL
            and token.start not in names
            # x::interval and cast(x as interval) are the type.
            and not (i > 0 and tokens[i - 1].token_type in (TokenType.DCOLON, TokenType.ALIAS))
            and not (tokens[i + 1 : i + 2] and tokens[i + 1].token_type is TokenType.STRING)
        ):
            raise _Refused("interval literal must be one plain string")


def _check_literals(text: str, rendering: str) -> None:
    """Rule 9: the rendering keeps every interval literal and to_char format."""
    source, rendered = Counter(_literals(text)), Counter(_literals(rendering))
    changed = (source - rendered) or (rendered - source)
    if changed:
        raise _Refused(_changed(min(changed)))


def _changed(literal: tuple[str, str]) -> str:
    kind, value = literal
    return f"rendering changes {kind}: {value!r}"


def _folded(text: str) -> str:
    """Interval text as Postgres reads it: case and whitespace don't count."""
    return " ".join(text.lower().split())


def _literals(sql: str) -> list[tuple[str, str]]:
    """The interval literals and to_char formats in ``sql``, read from its tokens."""
    tokens = Dialect.get_or_raise(_DIALECT).tokenize(sql)
    found: list[tuple[str, str]] = []
    for i, token in enumerate(tokens):
        following = tokens[i + 1 : i + 3]
        if (
            token.token_type is TokenType.INTERVAL
            and following[:1]
            and following[0].token_type in _STRINGS
        ):
            if (
                len(following) > 1
                and following[1].token_type is TokenType.IDENTIFIER
                and _read(following[1]) in _INTERVAL_FIELDS
            ):
                # interval '1' "day": Postgres reads "day" as a column alias,
                # sqlglot as the unit. Refused outright, not compared, so no
                # other literal can cancel it (rule 9 in the module docstring).
                raise _Refused(_changed(("an interval literal", _folded(following[0].text))))
            # A dollar-quoted interval string isn't counted, so the plain one the
            # rendering writes for it has no match here.
            if following[0].token_type is TokenType.STRING:
                found.append(_interval_literal(following[0], following[1:]))
        elif (
            token.token_type in _STRINGS
            and not (i > 0 and tokens[i - 1].token_type is TokenType.INTERVAL)
            and following[:1]
            and _is_stray_field(following[0], tokens[i - 1] if i > 0 else None)
        ):
            # now() + '1' day, or interval '1' day '1' hour: Postgres rejects the
            # text, while the rendering runs another value. Refused outright, not
            # compared, so no other literal can cancel it (rule 9 in the module
            # docstring).
            raise _Refused(_changed(_interval_literal(token, following[:1])))
        elif (
            token.token_type in (TokenType.NUMBER, TokenType.DCOLON)
            and (end := _type_end(tokens, i)) + 1 < len(tokens)
            and _is_stray_field(
                tokens[end + 1],
                # A cast's operand doesn't count: its value is no interval's.
                tokens[i - 1] if i > 0 and token.token_type is TokenType.NUMBER else None,
            )
        ):
            # current_date - 7 day, or 7::int day: Postgres rejects the text, the
            # rendering runs (7 AS day). Refused outright like the string above.
            start = tokens[_operand_start(tokens, i)].start
            value = f"{sql[start : tokens[end].end + 1]} {tokens[end + 1].text}"
            raise _Refused(_changed(("an interval literal", _folded(value))))
        elif (
            _read(token) == "to_char"
            and following[:1]
            and (following[0].token_type is TokenType.L_PAREN)
        ):
            fmt = _second_argument(tokens, i + 1)
            if fmt is not None:
                found.append(("a to_char format", fmt))
    return found


def _interval_literal(string: Token, after: list[Token]) -> tuple[str, str]:
    """An interval string, with the field word after it, as rule 9 compares it."""
    value = string.text
    if after and _is_field_word(after[0]):
        field = after[0].text
        # interval '1' day: the field word belongs to a whole-number literal.
        # After any other string the query is refused (rule 9 in the module
        # docstring).
        if not _SIGNED_INTEGER.fullmatch(value):
            raise _Refused(f"rendering changes an interval literal: {value!r} {field}")
        value += " " + field
    return ("an interval literal", _folded(value))


def _is_field_word(token: Token) -> bool:
    """An unquoted field word: a quoted "day" is an identifier, never a field."""
    return token.token_type is TokenType.VAR and _read(token) in _INTERVAL_FIELDS


def _is_stray_field(word: Token, before: Token | None) -> bool:
    """Whether ``word``, after a value that follows ``before``, is a field word no interval takes.

    MINUTE with a dotless i is an ordinary label to Postgres, and to sqlglot too
    except right after an interval's string or number: after INTERVAL or another
    field word.
    """
    return _is_field_word(word) and (
        word.text.isascii()
        or (
            before is not None
            and (before.token_type is TokenType.INTERVAL or _is_field_word(before))
        )
    )


def _read(token: Token) -> str:
    """A name as sqlglot looks it up, upper-cased (a dotless i is I, a long s is S), in lower case."""
    return token.text.upper().lower()


def _type_end(tokens: list[Token], i: int) -> int:
    """The index where the type after a ``::`` at ``i`` ends; a number is its own end."""
    if tokens[i].token_type is not TokenType.DCOLON:
        return i
    end = i + 1
    if tokens[end + 1 : end + 2] and tokens[end + 1].token_type is TokenType.L_PAREN:
        # Over the modifier, as in numeric(10, 2).
        end += 1
        depth = 1
        while depth > 0 and end + 1 < len(tokens):
            end += 1
            depth -= _nesting(tokens[end])
    # timestamp with time zone and timestamp(3) with time zone; sqlglot reads any
    # other type name as one token.
    zone = [_read(token) for token in tokens[end + 2 : end + 4]] == ["time", "zone"]
    return end + 3 if zone else end


def _operand_start(tokens: list[Token], i: int) -> int:
    """The index where the number at ``i``, or the operand of the ``::`` at ``i``, starts."""
    start = i
    while True:
        # Back over a bracketed group, as in (a + b)::int.
        depth = _nesting(tokens[start])
        while depth > 0 and start > 0:
            start -= 1
            depth += _nesting(tokens[start])
        if start == 0:
            return start
        here, before = tokens[start], tokens[start - 1]
        # .5, t.created, abs(2) and x[1] are written without a space.
        part = _adjoins(before, here) and (
            before.token_type is TokenType.DOT
            or (here.token_type in _AFTER_NAME and _PLAIN_WORD.match(before.text) is not None)
        )
        if not part and TokenType.DCOLON not in (here.token_type, before.token_type):
            return start
        start -= 1


def _adjoins(before: Token, token: Token) -> bool:
    return before.end + 1 == token.start


def _nesting(token: Token) -> int:
    return (token.token_type in _CLOSING) - (token.token_type in _OPENING)


def _second_argument(tokens: list[Token], open_paren: int) -> str | None:
    """The text of a call's second argument when it is one string token."""
    second = _arguments(tokens, open_paren)[1:2]
    return _only(second[0], {TokenType.STRING}) if second else None


def _only(argument: list[Token], kinds: Collection[TokenType]) -> str | None:
    """The text of an argument that is one token of these kinds, else None."""
    if len(argument) == 1 and argument[0].token_type in kinds:
        return argument[0].text
    return None


def _arguments(tokens: list[Token], open_paren: int) -> list[list[Token]]:
    """A call's arguments, split at its own commas; an ORDER BY belongs to the last one."""
    depth, ordered = 0, False
    arguments: list[list[Token]] = [[]]
    for token in tokens[open_paren:]:
        if token.token_type in _CLOSING:
            depth -= 1
        ordered = ordered or (depth == 1 and token.token_type is TokenType.ORDER_BY)
        if depth == 1 and token.token_type is TokenType.COMMA and not ordered:
            arguments.append([])
        elif depth > 0:
            arguments[-1].append(token)
        if token.token_type in _OPENING:
            depth += 1
        elif depth == 0:
            break
    return arguments if arguments != [[]] else []


def _surplus_keyword(arguments: list[list[Token]]) -> bool:
    """Whether a substring call has a FROM or FOR beside a comma, or the same one twice.

    Postgres takes neither, and sqlglot drops the value after the surplus one.
    """
    keywords: list[TokenType] = []
    depth, before = 0, None
    for argument in arguments:
        for token in argument:
            depth -= _nesting(token)
            # The FROM of IS DISTINCT FROM isn't substring's own.
            if depth == 0 and token.token_type in _KEYWORDS and before is not TokenType.DISTINCT:
                keywords.append(token.token_type)
            before = token.token_type
    return bool(keywords) and (len(arguments) > 1 or len(keywords) > len(set(keywords)))


def _first_line(error: Exception) -> str:
    lines = str(error).splitlines()
    return lines[0] if lines else type(error).__name__
