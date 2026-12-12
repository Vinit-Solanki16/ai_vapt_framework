# Held-out validation results

The held-out set contains 20 benign synthetic process cases, five each for evidence, state, scoring, and report scope. Expected labels and justifications were written before evaluation; every row remains `provisional` pending human adjudication.

Observed agreement is 20/20, with 1.0 accuracy in each family and a diagonal confusion matrix. Cases exercise explicit zero, missing values, non-finite input, evidence tampering, legacy synthetic hashes, scope rejection, retry/redirect separation, self-pivot rejection, and report reconciliation.

This result validates the executable process semantics represented by these fixtures. It does not estimate live vulnerability detection accuracy, recall, precision, or generalization to real applications.
