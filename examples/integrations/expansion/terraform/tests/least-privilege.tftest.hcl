mock_provider "aws" {
  override_during = plan

  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::aigov-local-fixture-no-account"
    }
  }
}

variables {
  bucket_name          = "aigov-local-fixture-no-account"
  role_name_prefix     = "aigov-test"
  writer_principal_arn = "arn:aws:iam::111111111111:role/fixture-writer"
  reader_principal_arn = "arn:aws:iam::222222222222:role/fixture-reader"
}

run "least_privilege" {
  command = plan

  assert {
    condition     = aws_s3_bucket_public_access_block.all.block_public_acls && aws_s3_bucket_public_access_block.all.block_public_policy && aws_s3_bucket_public_access_block.all.ignore_public_acls && aws_s3_bucket_public_access_block.all.restrict_public_buckets
    error_message = "Every public access block must remain active."
  }

  assert {
    condition     = one(jsondecode(aws_iam_role_policy.evidence["writer"].policy).Statement[0].Action) == "s3:PutObject" && one(jsondecode(aws_iam_role_policy.evidence["reader"].policy).Statement[0].Action) == "s3:GetObject"
    error_message = "Each role must keep only its own object action."
  }

  assert {
    condition     = one(jsondecode(aws_iam_role_policy.evidence["writer"].policy).Statement[0].Resource) == "arn:aws:s3:::aigov-local-fixture-no-account/audit-evidence/*" && one(jsondecode(aws_iam_role_policy.evidence["reader"].policy).Statement[0].Resource) == "arn:aws:s3:::aigov-local-fixture-no-account/audit-evidence/*"
    error_message = "Role permissions must remain inside the evidence prefix."
  }

  assert {
    condition     = jsondecode(aws_iam_role.evidence["writer"].assume_role_policy).Statement[0].Principal.AWS != jsondecode(aws_iam_role.evidence["reader"].assume_role_policy).Statement[0].Principal.AWS
    error_message = "Auditor and writer trust must use different principals."
  }
}

run "reject_same_role" {
  command = plan
  variables {
    reader_principal_arn = "arn:aws:iam::111111111111:role/fixture-writer"
  }
  expect_failures = [aws_s3_bucket.evidence]
}
