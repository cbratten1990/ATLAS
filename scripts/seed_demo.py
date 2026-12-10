"""
Command-line demonstration database seeding utility for ATLAS.

Populate the local ATLAS database with synthetic enterprise assets,
vulnerabilities, and asset-vulnerability associations.

Responsibilities:
    - Provide an explicitly invoked demonstration seeding command.
    - Display the target database location.
    - Require confirmation before modifying persistent data.
    - Report successful insertion statistics.
    - Handle validation and database persistence failures.
    - Return appropriate command-line exit codes.

This utility is intended for local demonstrations and portfolio
presentations. It must not be used to represent actual security findings.

Usage:
    uv run python scripts/seed_demo.py
    uv run python scripts/seed_demo.py --yes
    uv run python scripts/seed_demo.py --help
"""

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from atlas.database import engine
from atlas.demo_seed import (
    DemoSeedError,
    DemoSeedResult,
    seed_demo_database,
)

# =============================================================================
# COMMAND-LINE CONFIGURATION
# =============================================================================


# Configure the demonstration seeding command-line interface.
def build_argument_parser() -> argparse.ArgumentParser:
    """
    Construct the argument parser for the demonstration seed utility.

    Returns:
        argparse.ArgumentParser: Configured command-line parser
            supporting optional noninteractive confirmation.
    """
    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        description=(
            "Populate the local ATLAS database with synthetic "
            "demonstration assets and vulnerabilities."
        )
    )

    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip the interactive confirmation prompt.",
    )

    return parser


# =============================================================================
# DEMONSTRATION SEEDING OUTPUT
# =============================================================================


# Display the target database and demonstration data warning.
def display_seed_information() -> None:
    """
    Display information about the demonstration seed operation.

    Resolve the configured SQLite database path and inform the
    operator that all inserted security findings are synthetic.
    """
    database_name: str | None = engine.url.database

    print()
    print("=" * 64)
    print("ATLAS | Demonstration Database Seeder")
    print("=" * 64)

    if database_name is not None:
        database_path: Path = Path(database_name).resolve()
        print(f"Target database: {database_path}")

    print()
    print("This operation inserts synthetic demonstration data.")
    print("Existing matching records will be preserved.")
    print("Conflicting records will cause the operation to abort.")
    print("No existing records will be deleted or overwritten.")
    print()


# Display the statistics returned by a successful seed operation.
def display_seed_result(result: DemoSeedResult) -> None:
    """
    Display structured demonstration insertion statistics.

    Args:
        result: Statistics returned after a successful database
            seed transaction.
    """
    print()
    print("=" * 64)
    print("Demonstration Seeding Complete")
    print("=" * 64)

    print(f"Assets created:          {result.assets_created}")
    print(f"Vulnerabilities created: {result.vulnerabilities_created}")
    print(f"Associations created:    {result.associations_created}")
    print("-" * 64)
    print(f"Total entries created:   {result.total_created}")

    if result.total_created == 0:
        print()
        print("All configured demonstration records already exist.")

    print("=" * 64)


# =============================================================================
# COMMAND-LINE ENTRY POINT
# =============================================================================


# Execute the demonstration seeding command.
def main(argv: list[str] | None = None) -> int:
    """
    Execute the ATLAS demonstration database seeding utility.

    Parse command-line arguments, display the target database,
    request confirmation when necessary, and execute the atomic
    demonstration seed operation.

    Args:
        argv: Optional command-line arguments. When None, arguments
            are read from the current process.

    Returns:
        int: Zero when seeding succeeds or is declined, one when
            validation or database persistence fails, and 130
            when the operation is interrupted.
    """
    parser: argparse.ArgumentParser = build_argument_parser()
    arguments: argparse.Namespace = parser.parse_args(argv)

    try:
        display_seed_information()

        # Require explicit confirmation unless --yes was supplied.
        if not arguments.yes:
            confirmation: str = (
                input("Continue with demonstration seeding? [y/N]: ").strip().lower()
            )

            if confirmation not in {"y", "yes"}:
                print("Demonstration seeding cancelled.")
                return 0

        # Execute the atomic demonstration seed operation.
        result: DemoSeedResult = seed_demo_database(engine)

        # Report statistics only after successful persistence.
        display_seed_result(result)

        return 0

    except (DemoSeedError, ValidationError) as error:
        print(
            f"Demonstration seeding rejected: {error}",
            file=sys.stderr,
        )
        return 1

    except SQLAlchemyError:
        print(
            "Demonstration seeding failed due to a database error.",
            file=sys.stderr,
        )
        return 1

    except EOFError:
        print(
            "No confirmation received. Seeding cancelled.",
            file=sys.stderr,
        )
        return 1

    except KeyboardInterrupt:
        print(
            "\nDemonstration seeding interrupted.",
            file=sys.stderr,
        )
        return 130

    finally:
        # Release database connection pool resources.
        engine.dispose()


# Execute the utility when invoked directly from the command line.
if __name__ == "__main__":
    raise SystemExit(main())
