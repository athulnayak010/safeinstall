# SafeInstall

Check a package for known vulnerabilities **before** you install it.

SafeInstall asks Google's [OSV database](https://osv.dev) about the package and version, shows the problems and the fixed version, and installs only if you agree. It supports Python (pip), JavaScript (npm) and Java (Maven).

## Install

Step 1: install it (one time):

```
pip install installguard
```

Step 2: use it with the command `safeinstall`:

```
safeinstall install <package>
```

**Note:** you install it with the name `installguard`, but you run it with the name `safeinstall`.

Requires Python 3.8 or newer. For JavaScript packages, Node.js (npm) must also be installed.

## Use

| I want to install | I type |
|---|---|
| A Python package | `safeinstall install flask` |
| A Python package, exact version | `safeinstall install flask==0.12` |
| A JavaScript package, exact version | `safeinstall install axios@0.21.1` |
| A Java library (version required) | `safeinstall install org.apache.logging.log4j:log4j-core:2.14.1` |

If you give no version for a Python or JavaScript package, SafeInstall checks the latest one. If a name exists in both Python and JavaScript, it shows a numbered list and asks you to choose. Using `==` (Python) or `@` (JavaScript) in the command skips the list.

After the check, you choose: `s` installs the safe version, `y` installs your version anyway, `n` cancels and installs nothing. If no problems are found, it asks `Continue with installation? (y/n)`.

## Where it installs

- **Python:** into the Python that runs SafeInstall. If your project uses a virtual environment, activate it first and install SafeInstall inside it.
- **JavaScript:** into the folder you are in. Run it where your `package.json` is.
- **Java:** it adds a `<dependency>` block to the `pom.xml` in your current folder and saves a backup as `pom.xml.bak`. It does not download the library, so run your Maven build afterwards. If there is no `pom.xml`, it prints the block for you to paste.

## Try it

This old Flask version has known vulnerabilities. Type `n` at the question, so nothing is installed:

```
safeinstall install flask==0.12
```

## If `safeinstall` is not recognized

On Windows, Python's Scripts folder may not be on your PATH. This does the same thing:

```
python -m safeinstall install flask==0.12
```

## Limits

- It only knows published vulnerabilities.
- It checks one package at a time.
- It does not check that the version you type exists. Double-check the version number.
- For Java, you must give the version. It edits `pom.xml`, and you run your build afterwards.
- Go and C# are not supported yet.
